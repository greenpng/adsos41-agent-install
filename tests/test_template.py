"""AdsOS 4.1 公开安装入口离线 CLI 与拒绝护栏测试（不执行主机安装或网络操作）。"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install" / "adsos4_agent_install.py"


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
