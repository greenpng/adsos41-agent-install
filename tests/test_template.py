"""AdsOS 4.1 公开安装入口离线 CLI 与拒绝护栏测试（不执行主机安装或网络操作）。"""
import hashlib
import http.server
import io
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install" / "adsos4_agent_install.py"
sys.path.insert(0, str(ROOT / "install"))
import adsos4_agent_install as inst  # noqa: E402


def _openssl_available():
    try:
        return subprocess.run(["openssl", "version"], capture_output=True).returncode == 0
    except OSError:
        return False


class InstallerEntryTests(unittest.TestCase):
    def invoke(self, *args):
        with tempfile.TemporaryDirectory() as empty_path:
            env = dict(os.environ, PATH=empty_path)
            return subprocess.run(
                [sys.executable, str(INSTALLER), *args],
                env=env,
                capture_output=True,
                text=True,
                timeout=5,
            )

    def test_installer_and_publication_entries_present(self):
        self.assertTrue(INSTALLER.is_file())
        pub = json.loads((ROOT / "publication.json").read_text())
        self.assertEqual(pub["repository"], "greenpng/adsos41-agent-install")
        self.assertTrue(any(item["path"] == "install/adsos4_agent_install.py" for item in pub["files"]))

    def test_help_succeeds_without_host_commands(self):
        result = self.invoke("--help")
        self.assertEqual(result.returncode, 0)
        self.assertIn("adsos4_agent_install", result.stdout)

    def test_missing_subcommand_rejected(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 2)

    def test_install_missing_required_flags_rejected(self):
        result = self.invoke("install", "--site", "https://example.invalid")
        self.assertEqual(result.returncode, 2)

    def test_verify_candidate_missing_policy_file_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            missing_policy = str(Path(tmpdir) / "missing-policy.json")
            result = self.invoke(
                "verify-candidate",
                "--policy",
                missing_policy,
                "--distribution-url",
                "https://example.invalid/release",
                "--layout",
                "object",
                "--download-dir",
                tmpdir,
            )
            self.assertEqual(result.returncode, 1)
            self.assertIn("FAILED:", result.stderr)

    def test_verify_candidate_insecure_distribution_url_refused(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            policy_path = Path(tmpdir) / "policy.json"
            policy_path.write_text(
                json.dumps(
                    {
                        "format": "adsos4.release-policy.v1",
                        "module": "cluster-agent",
                        "application": "cluster-agent",
                        "version": "4.1.0",
                        "environment": "development",
                        "min_serial": 1,
                        "module_digest": "sha256:" + "0" * 64,
                        "keys": [
                            {
                                "keyid": "sha256:" + "0" * 64,
                                "spki_b64": "MCowBQYDK2VwAyEA" + "A" * 43 + "=",
                            }
                        ],
                    }
                )
            )
            result = self.invoke(
                "verify-candidate",
                "--policy",
                str(policy_path),
                "--distribution-url",
                "http://example.invalid/release",
                "--layout",
                "object",
                "--download-dir",
                tmpdir,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("REFUSED:", result.stderr)


class Wave34RollbackUninstallAndNodeMTLSNegativeTests(unittest.TestCase):
    """DEEP-GAP-05: offline coverage for --rollback-root crash-restore,
    uninstall --purge-state --retain-root preservation, and --layout node-mtls
    untrusted-CA negative control (no real host mutations)."""

    def test_rollback_root_crash_restore_restores_binary_and_unit(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-rb-pub-") as work:
            bin_dir = os.path.join(work, "bin")
            unit_dir = os.path.join(work, "systemd")
            trust_dir = os.path.join(work, "trust")
            rollback_root = os.path.join(work, "rollback")
            os.makedirs(bin_dir, mode=0o755)
            os.makedirs(unit_dir, mode=0o755)
            os.makedirs(trust_dir, mode=0o755)

            binary_path = os.path.join(bin_dir, inst.AGENT_BINARY_NAME)
            unit_path = os.path.join(unit_dir, inst.SERVICE_NAME)
            trust_path = os.path.join(trust_dir, "release-trust.json")

            orig_binary = b"#!/bin/sh\necho adsos4-agent-v4.1.0\n"
            orig_unit = "[Unit]\nDescription=AdsOS Agent v4.1.0\n[Service]\nExecStart=/usr/local/bin/adsos4-agent\n"
            orig_trust = '{"format":"adsos4.release-trust.v1","threshold":1}\n'

            with open(binary_path, "wb") as fh:
                fh.write(orig_binary)
            os.chmod(binary_path, 0o755)
            with open(unit_path, "w", encoding="utf-8") as fh:
                fh.write(orig_unit)
            os.chmod(unit_path, 0o644)
            with open(trust_path, "w", encoding="utf-8") as fh:
                fh.write(orig_trust)
            os.chmod(trust_path, 0o644)

            snapshot = inst.snapshot_existing_agent(
                binary_path, unit_path, trust_path, rollback_root, ts=1770000000
            )
            self.assertTrue(snapshot["binary_existed"])
            self.assertTrue(snapshot["unit_existed"])
            self.assertTrue(os.path.isdir(snapshot["snapshot_dir"]))
            self.assertEqual(os.stat(rollback_root).st_mode & 0o777, 0o700)

            # Simulate an interrupted/crashed upgrade that overwrote binary and unit with broken files.
            with open(binary_path, "wb") as fh:
                fh.write(b"#!/bin/sh\nexit 99 # corrupted partial upgrade\n")
            with open(unit_path, "w", encoding="utf-8") as fh:
                fh.write("[Unit]\nDescription=Broken\n")

            calls = []

            class FakeRunner:
                def run(self, argv):
                    calls.append(list(argv))
                    return 0, ""

            logs = []
            res = inst.restore_agent_snapshot(snapshot, FakeRunner(), True, logs.append)
            self.assertTrue(res["restored"])
            self.assertEqual(Path(binary_path).read_bytes(), orig_binary)
            self.assertEqual(Path(unit_path).read_text(encoding="utf-8"), orig_unit)
            self.assertEqual(Path(trust_path).read_text(encoding="utf-8"), orig_trust)
            self.assertEqual(os.stat(binary_path).st_mode & 0o777, 0o755)
            self.assertIn(["systemctl", "daemon-reload"], calls)
            self.assertIn(["systemctl", "restart", inst.SERVICE_NAME], calls)

    def test_uninstall_purge_state_preserves_retain_root_and_refuses_overlap(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-uninst-pub-") as work:
            state_dir = os.path.join(work, "state")
            retain_root = os.path.join(work, "retained-data")
            bin_dir = os.path.join(work, "bin")
            unit_dir = os.path.join(work, "systemd")
            trust_dir = os.path.join(work, "trust")
            for d in (state_dir, retain_root, bin_dir, unit_dir, trust_dir):
                os.makedirs(d, mode=0o755, exist_ok=True)

            binary_path = os.path.join(bin_dir, inst.AGENT_BINARY_NAME)
            unit_path = os.path.join(unit_dir, inst.SERVICE_NAME)
            trust_path = os.path.join(trust_dir, "release-trust.json")
            state_marker = os.path.join(state_dir, "registration.json")
            retained_file = os.path.join(retain_root, "ledger-archive.dat")

            Path(binary_path).write_bytes(b"#!/bin/sh\nexit 0\n")
            Path(unit_path).write_text("[Unit]\nDescription=Agent\n", encoding="utf-8")
            Path(trust_path).write_text("{}\n", encoding="utf-8")
            Path(state_marker).write_text('{"state":"registered"}\n', encoding="utf-8")
            Path(retained_file).write_text("critical-business-data-must-survive", encoding="utf-8")

            class FakeRunner:
                def __init__(self):
                    self.calls = []

                def run(self, argv):
                    self.calls.append(list(argv))
                    return 0, ""

            args = SimpleNamespace(
                state_dir=state_dir,
                binary_path=binary_path,
                unit_path=unit_path,
                release_trust_file=trust_path,
                retain_root=retain_root,
                dry_run=False,
                force=True,
                purge_state=True,
            )
            runner = FakeRunner()
            buf = io.StringIO()
            with patch.object(inst, "_require_root", return_value=None), redirect_stdout(buf):
                report = inst.run_uninstall(args, lambda _msg: None, runner=runner)

            self.assertTrue(report["uninstalled"])
            self.assertTrue(report["retain_root_preserved"])
            self.assertTrue(report["steps"]["purge_state"]["removed"])
            self.assertFalse(os.path.exists(state_dir))
            self.assertFalse(os.path.exists(binary_path))
            self.assertFalse(os.path.exists(unit_path))
            self.assertFalse(os.path.exists(trust_path))
            # Retained root and its payload MUST remain untouched.
            self.assertTrue(os.path.isdir(retain_root))
            self.assertEqual(Path(retained_file).read_text(encoding="utf-8"), "critical-business-data-must-survive")

            # Negative control: --purge-state MUST refuse if --retain-root is inside or overlaps --state-dir.
            overlap_retain = os.path.join(work, "state-overlap", "nested-retain")
            overlap_state = os.path.join(work, "state-overlap")
            os.makedirs(overlap_retain, exist_ok=True)
            bad_args = SimpleNamespace(
                state_dir=overlap_state,
                binary_path=binary_path,
                unit_path=unit_path,
                release_trust_file=trust_path,
                retain_root=overlap_retain,
                dry_run=False,
                force=True,
                purge_state=True,
            )
            with patch.object(inst, "_require_root", return_value=None):
                with self.assertRaises(inst.Refused) as ctx:
                    inst.run_uninstall(bad_args, lambda _msg: None, runner=runner)
            self.assertIn("--retain-root", str(ctx.exception))
            self.assertTrue(os.path.isdir(overlap_retain))

    @unittest.skipUnless(_openssl_available(), "system OpenSSL is required")
    def test_node_mtls_untrusted_ca_negative_control_fails_closed(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-mtls-neg-") as work:
            def mk_ca(prefix, cn):
                ca_key = os.path.join(work, f"{prefix}-ca.key")
                ca_crt = os.path.join(work, f"{prefix}-ca.crt")
                subprocess.run(
                    ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                subprocess.run(
                    ["openssl", "req", "-x509", "-new", "-key", ca_key, "-subj", f"/CN={cn}", "-days", "5", "-out", ca_crt],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                )
                return ca_key, ca_crt

            srv_ca_key, srv_ca_crt = mk_ca("srv", "server-ca-a")
            _, wrong_ca_crt = mk_ca("untrusted", "wrong-ca-b")
            cli_ca_key, cli_ca_crt = mk_ca("cli", "client-ca")

            # Server cert signed by srv_ca_crt for 127.0.0.1
            srv_key = os.path.join(work, "srv.key")
            srv_csr = os.path.join(work, "srv.csr")
            srv_crt = os.path.join(work, "srv.crt")
            srv_ext = os.path.join(work, "srv.ext")
            Path(srv_ext).write_text("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n", encoding="utf-8")
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "req", "-new", "-key", srv_key, "-subj", "/CN=localhost", "-out", srv_csr],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", srv_ca_crt, "-CAkey", srv_ca_key,
                            "-CAcreateserial", "-days", "5", "-extfile", srv_ext, "-out", srv_crt],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            # Client cert signed by cli_ca_crt
            cli_key = os.path.join(work, "cli.key")
            cli_csr = os.path.join(work, "cli.csr")
            cli_crt = os.path.join(work, "cli.crt")
            cli_ext = os.path.join(work, "cli.ext")
            Path(cli_ext).write_text("extendedKeyUsage=clientAuth\n", encoding="utf-8")
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", cli_key],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "req", "-new", "-key", cli_key, "-subj", "/CN=nd_test_01", "-out", cli_csr],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "x509", "-req", "-in", cli_csr, "-CA", cli_ca_crt, "-CAkey", cli_ca_key,
                            "-CAcreateserial", "-days", "5", "-extfile", cli_ext, "-out", cli_crt],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.chmod(cli_key, 0o600)
            os.chmod(cli_crt, 0o600)

            class QuietHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"{}")

                def log_message(self, format, *args):
                    return

            server = http.server.HTTPServer(("127.0.0.1", 0), QuietHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=srv_crt, keyfile=srv_key)
            ctx.load_verify_locations(cafile=cli_ca_crt)
            ctx.verify_mode = ssl.CERT_REQUIRED
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                dl_root = os.path.join(work, "downloads")
                os.makedirs(dl_root, mode=0o700)
                enrolled = {"cert_path": cli_crt, "key_path": cli_key}
                trust = {
                    "format": inst.RELEASE_TRUST_FORMAT,
                    "environment": "development",
                    "threshold": 1,
                    "public_keys_spki_base64": [],
                }
                with self.assertRaises(inst.Refused) as err:
                    inst.download_and_verify_node_mtls(
                        pinned_policy=None,
                        trust=trust,
                        target_version="4.1.0",
                        node_api_origin=f"https://127.0.0.1:{port}",
                        ca_file=wrong_ca_crt,
                        enrolled=enrolled,
                        download_root=dl_root,
                        now_nanos=1770000000 * 10**9,
                        log=lambda _msg: None,
                    )
                msg = str(err.exception).lower()
                self.assertTrue(
                    "certificate" in msg or "ssl" in msg or "tls" in msg or "verify" in msg or "fetch" in msg,
                    f"expected TLS/CA verification refusal, got: {err.exception}",
                )
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
