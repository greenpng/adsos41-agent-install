#!/usr/bin/env python3
"""Module-basic tests for the trusted 4.0 Agent installer (src/install).

These tests cover: the existing Ed25519 DSSE candidate verification port
(legitimate fixture + every required negative), the strict download layer
(origin/size/digest/redirect controls and retry/interruption behavior), the
path/argument guards that run before any host operation, and the product
install chain driven through a fake command runner (never a real install).

They are honest about scope: nothing here installs on a real host, touches
systemd, K3s or the domestic servers, and no test claims a real installation.
Run with:  python3 -m unittest install_test -v   (cwd: src/install)
System OpenSSL must be present (the installer's verification backend).
"""

import base64
import copy
import hashlib
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone
from io import StringIO
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import adsos4_agent_install as inst  # noqa: E402

NOW = int(datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc).timestamp()) * 10 ** 9
ISSUED = "2026-01-01T00:00:00Z"
EXPIRES = "2027-01-01T00:00:00Z"
COMMIT = "a" * 40
BINARY = b"#!/fake verified adsos4-agent binary\n" + bytes(range(256)) * 8
PAYLOAD_TYPE = inst.PAYLOAD_TYPE


def openssl_available():
    try:
        result = subprocess.run(["openssl", "version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return result.returncode == 0
    except OSError:
        return False


def openssl_keypair(workdir):
    """Ed25519 keypair via the system OpenSSL; returns (key_pem, spki_b64, keyid)."""
    key = os.path.join(workdir, "release-key.pem")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", key],
                   check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    der = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                         check=True, stdout=subprocess.PIPE).stdout
    return key, base64.b64encode(der).decode(), "sha256:" + hashlib.sha256(der).hexdigest()


def openssl_sign(key_pem, message):
    with tempfile.TemporaryDirectory(prefix="adsos4-sign-") as work:
        message_path = os.path.join(work, "m")
        signature_path = os.path.join(work, "s")
        with open(message_path, "wb") as handle:
            handle.write(message)
        subprocess.run(["openssl", "pkeyutl", "-sign", "-inkey", key_pem, "-rawin",
                        "-in", message_path, "-out", signature_path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(signature_path, "rb") as handle:
            return handle.read()


def pae(payload_type, payload):
    return b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type.encode() + b" " + \
        str(len(payload)).encode() + b" " + payload


def canonical_manifest_text(module="cluster-agent", application="cluster-agent", version="4.0.0",
                            environment="development", serial=1, issued=ISSUED, expires=EXPIRES,
                            commit=COMMIT, dirty=False, files=None, with_digest=True):
    """Hand-built Go json.Marshal form of the candidate manifest (independent of the port)."""
    if files is None:
        files = [{"path": "bin/adsos4-agent", "size": len(BINARY), "mode": 0o755,
                  "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()}]
    files_text = ",".join('{"path":"%s","size":%d,"mode":%d,"sha256":"%s"}' %
                          (f["path"], f["size"], f["mode"], f["sha256"]) for f in files)
    base = ('{"format":"adsos4.candidate.v1","module":"%s","application":"%s","version":"%s",'
            '"os":"linux","arch":"amd64","environment":"%s","source_commit":"%s","source_dirty":%s,'
            '"serial":%d,"issued_at":"%s","expires_at":"%s","files":[%s]}' %
            (module, application, version, environment, commit, "true" if dirty else "false",
             serial, issued, expires, files_text))
    if not with_digest:
        return base, ""
    digest = "sha256:" + hashlib.sha256(b"adsos4-candidate-v1\x00" + base.encode()).hexdigest()
    return base[:-1] + ',"module_digest":"%s"}' % digest, digest


def envelope_text(payload_text, key_pem, keyid, tamper=False):
    payload = payload_text.encode()
    signature = bytearray(openssl_sign(key_pem, pae(PAYLOAD_TYPE, payload)))
    if tamper:
        signature[10] ^= 1
    return json.dumps({"payload": base64.b64encode(payload).decode(),
                       "payloadType": PAYLOAD_TYPE,
                       "signatures": [{"keyid": keyid, "sig": base64.b64encode(bytes(signature)).decode()}]})


def build_candidate(workdir, payload_text, key_pem, keyid, binary=BINARY, binary_mode=0o755,
                    envelope=None):
    """A real on-disk candidate directory: candidate.dsse.json + bin/adsos4-agent."""
    candidate = os.path.join(workdir, "candidate")
    os.makedirs(os.path.join(candidate, "bin"), exist_ok=True)
    envelope = envelope if envelope is not None else envelope_text(payload_text, key_pem, keyid)
    with open(os.path.join(candidate, "candidate.dsse.json"), "w") as handle:
        handle.write(envelope)
    os.chmod(os.path.join(candidate, "candidate.dsse.json"), 0o644)
    target = os.path.join(candidate, "bin", "adsos4-agent")
    with open(target, "wb") as handle:
        handle.write(binary)
    os.chmod(target, binary_mode)
    return candidate


def operator_policy(**overrides):
    policy = {
        "version": 1, "module": "cluster-agent", "application": "cluster-agent",
        "release_version": "4.0.0", "os": "linux", "arch": "amd64", "environment": "development",
        "expected_digest": "", "min_serial": 1, "threshold": 1,
        "public_keys_spki_base64": [], "max_total_bytes": 1 << 30,
    }
    policy.update(overrides)
    return policy


@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
class PrimitivesTest(unittest.TestCase):
    def test_self_test_vector_and_negatives(self):
        inst._openssl_ed25519_available()  # must not raise
        self.assertTrue(inst.ed25519_verify(inst._OPENSSL_SELF_TEST_PK,
                                            inst._OPENSSL_SELF_TEST_MSG, inst._OPENSSL_SELF_TEST_SIG))
        bad = bytearray(inst._OPENSSL_SELF_TEST_SIG)
        bad[0] ^= 1
        self.assertFalse(inst.ed25519_verify(inst._OPENSSL_SELF_TEST_PK,
                                             inst._OPENSSL_SELF_TEST_MSG, bytes(bad)))
        self.assertFalse(inst.ed25519_verify(inst._OPENSSL_SELF_TEST_PK, b"\x73",
                                             inst._OPENSSL_SELF_TEST_SIG))

    def test_openssl_generated_signature_roundtrip(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-test-") as work:
            key, spki, keyid = openssl_keypair(work)
            message = pae(PAYLOAD_TYPE, b'{"format":"adsos4.candidate.v1"}')
            raw_key, _ = inst._spki_public_key(spki)
            self.assertTrue(inst.ed25519_verify(raw_key, message, openssl_sign(key, message)))
            self.assertFalse(inst.ed25519_verify(raw_key, message + b"x", openssl_sign(key, message)))
            self.assertEqual(inst._spki_public_key(spki)[1], keyid)


@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
class CandidateVerificationTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="adsos4-install-test-")
        self.addCleanup(shutil.rmtree, self.work, True)
        self.key, self.spki, self.keyid = openssl_keypair(self.work)
        self.payload, self.digest = canonical_manifest_text()
        self.candidate = build_candidate(self.work, self.payload, self.key, self.keyid)
        self.policy = operator_policy(expected_digest=self.digest, public_keys_spki_base64=[self.spki])

    def verify(self, policy=None, now=NOW, candidate=None):
        return inst.verify_candidate_directory(candidate or self.candidate,
                                               policy or self.policy, now)

    def test_legitimate_candidate_verifies(self):
        result = self.verify()
        self.assertTrue(result["integrity_verified"])
        self.assertFalse(result["installation_performed"])
        self.assertEqual(result["module"], "cluster-agent")
        self.assertEqual(result["module_digest"], self.digest)
        self.assertEqual(result["signers"], [self.keyid])
        self.assertEqual(result["files"], 1)
        self.assertEqual(result["bytes"], len(BINARY))

    def test_canonical_time_forms_and_fraction_equivalence(self):
        # Go time.Time JSON always marshals canonically, but time.Parse accepts
        # equivalent spellings; the digest is computed over the canonical form,
        # so a payload carrying "+00:00" or a zero-padded fraction must digest
        # exactly like its canonical Z form.
        canonical, digest = canonical_manifest_text(issued="2026-01-01T00:00:00.5Z")
        self.assertIn('"issued_at":"2026-01-01T00:00:00.5Z"', canonical)
        raw_forms = canonical.replace('"issued_at":"2026-01-01T00:00:00.5Z"',
                                      '"issued_at":"2026-01-01T00:00:00.500000000Z"')
        self.assertIn('"issued_at":"2026-01-01T00:00:00.500000000Z"', raw_forms)
        self.assertNotEqual(raw_forms, canonical)
        candidate = build_candidate(self.work, raw_forms, self.key, self.keyid)
        policy = operator_policy(expected_digest=digest, public_keys_spki_base64=[self.spki])
        result = self.verify(policy=policy, candidate=candidate)
        self.assertEqual(result["module_digest"], digest)

    def test_truncated_envelope_rejected(self):
        envelope_path = os.path.join(self.candidate, "candidate.dsse.json")
        raw = open(envelope_path, "rb").read()
        with open(envelope_path, "wb") as handle:
            handle.write(raw[: len(raw) // 2])
        with self.assertRaises(inst.Refused):
            self.verify()

    def test_truncated_binary_rejected(self):
        binary_path = os.path.join(self.candidate, "bin", "adsos4-agent")
        with open(binary_path, "r+b") as handle:
            handle.truncate(len(BINARY) - 1)
        with self.assertRaises(inst.Refused):
            self.verify()

    def test_tampered_byte_rejected(self):
        binary_path = os.path.join(self.candidate, "bin", "adsos4-agent")
        with open(binary_path, "r+b") as handle:
            first = handle.read(1)
            handle.seek(0)
            handle.write(bytes([first[0] ^ 1]))
        with self.assertRaises(inst.Refused):
            self.verify()

    def test_tampered_signature_rejected(self):
        envelope = envelope_text(self.payload, self.key, self.keyid, tamper=True)
        candidate = build_candidate(self.work, self.payload, self.key, self.keyid, envelope=envelope)
        with self.assertRaises(inst.Refused):
            self.verify(candidate=candidate)

    def test_wrong_pinned_key_rejected(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-test-") as work:
            _, other_spki, _ = openssl_keypair(work)
            with self.assertRaises(inst.Refused):
                self.verify(operator_policy(expected_digest=self.digest,
                                            public_keys_spki_base64=[other_spki]))

    def test_policy_variant_rejections(self):
        variants = {
            "wrong module": {"module": "ad-display", "application": "ad-display"},
            "wrong version": {"release_version": "4.0.1"},
            "wrong environment": {"environment": "production"},
            "min serial downgrade": {"min_serial": 2},
            "oversized bound": {"max_total_bytes": len(BINARY) - 1},
        }
        for name, overrides in variants.items():
            with self.subTest(name):
                with self.assertRaises(inst.Refused):
                    self.verify(operator_policy(expected_digest=self.digest,
                                                public_keys_spki_base64=[self.spki], **overrides))

    def test_expired_and_future_rejected(self):
        later = int(datetime(2027, 6, 1, tzinfo=timezone.utc).timestamp()) * 10 ** 9
        with self.assertRaises(inst.Refused):
            self.verify(now=later)
        earlier = int(datetime(2025, 6, 1, tzinfo=timezone.utc).timestamp()) * 10 ** 9
        with self.assertRaises(inst.Refused):
            self.verify(now=earlier)

    def test_duplicate_json_keys_rejected(self):
        duplicate_envelope = ('{"payload":"e30","payloadType":"%s","payload":"e30",'
                              '"signatures":[{"keyid":"%s","sig":"%s"}]}') % (
            PAYLOAD_TYPE, "sha256:" + "0" * 64, "A" * 88)
        candidate = build_candidate(self.work, self.payload, self.key, self.keyid,
                                    envelope=duplicate_envelope)
        with self.assertRaises(inst.Refused):
            self.verify(candidate=candidate)
        # Duplicate keys inside the signed payload are rejected as well.
        text, _ = canonical_manifest_text()
        duplicated = text.replace('"serial":1', '"serial":1,"serial":1', 1)
        candidate = build_candidate(self.work, duplicated, self.key, self.keyid)
        with self.assertRaises(inst.Refused):
            self.verify(candidate=candidate)

    def test_unknown_field_rejected(self):
        text, _ = canonical_manifest_text()
        extended = text[:-1] + ',"extra":"x"}'
        candidate = build_candidate(self.work, extended, self.key, self.keyid)
        with self.assertRaises(inst.Refused):
            self.verify(candidate=candidate)

    def test_non_boolean_source_dirty_rejected(self):
        text, _ = canonical_manifest_text()
        candidate = build_candidate(self.work, text.replace('"source_dirty":false', '"source_dirty":1'),
                                    self.key, self.keyid)
        with self.assertRaises(inst.Refused):
            self.verify(candidate=candidate)

    def test_traversal_paths_rejected(self):
        for bad in ("bin/../evil", "/etc/passwd", "a/../b"):
            text, digest = canonical_manifest_text(files=[{
                "path": bad, "size": len(BINARY), "mode": 0o755,
                "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()}])
            policy = operator_policy(expected_digest=digest, public_keys_spki_base64=[self.spki])
            with self.assertRaises(inst.Refused):
                self.verify(policy=policy)

    def test_symlink_rejected(self):
        binary_path = os.path.join(self.candidate, "bin", "adsos4-agent")
        os.rename(binary_path, binary_path + ".real")
        os.symlink(binary_path + ".real", binary_path)
        with self.assertRaises(inst.Refused):
            self.verify()

    def test_extra_file_rejected(self):
        with open(os.path.join(self.candidate, "bin", "extra.sh"), "w") as handle:
            handle.write("nope")
        with self.assertRaises(inst.Refused):
            self.verify()

    def test_wrong_disk_mode_rejected(self):
        binary_path = os.path.join(self.candidate, "bin", "adsos4-agent")
        os.chmod(binary_path, 0o644)
        with self.assertRaises(inst.Refused):
            self.verify()

    def test_product_gate(self):
        files = [{"path": "bin/adsos4-agent", "size": len(BINARY), "mode": 0o755,
                  "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
                 {"path": "scripts/run.sh", "size": 4, "mode": 0o755, "sha256": "sha256:" + "0" * 64}]
        text, _ = canonical_manifest_text(files=files)
        manifest = inst._strict_json(text, "manifest", inst.MAX_METADATA)
        with self.assertRaises(inst.Refused):
            inst._check_product_gate(manifest)
        files[0]["mode"] = 0o644
        text, _ = canonical_manifest_text(files=files)
        manifest = inst._strict_json(text, "manifest", inst.MAX_METADATA)
        with self.assertRaises(inst.Refused):
            inst._check_product_gate(manifest)


class FakeResponse:
    def __init__(self, status, body, headers=None, fail_after=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.fail_after = fail_after
        self.read_count = 0

    def read(self, size):
        self.read_count += 1
        if self.fail_after is not None and self.read_count > self.fail_after:
            raise ConnectionError("simulated connection reset mid-stream")
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk

    def getheader(self, name, default=None):
        return self.headers.get(name, default)


class FakeConnection:
    """Scripted HTTPS connection: each path maps to a list of scripted responses."""

    def __init__(self, schedule):
        self.schedule = schedule
        self.requests = []
        self.closed = False

    def request(self, method, path):
        self.requests.append((method, path))

    def getresponse(self):
        path = self.requests[-1][1]
        script = self.schedule[path]
        if not script:
            raise ConnectionError("no scripted response for " + path)
        entry = script.pop(0)
        if isinstance(entry, Exception):
            raise entry
        return entry

    def close(self):
        self.closed = True


def fake_factory(schedule, log):
    created = []

    def factory(host, port, context, timeout):
        connection = FakeConnection(schedule)
        created.append(connection)
        log.append(("connect", host, port))
        return connection

    factory.created = created
    return factory


class DownloaderTest(unittest.TestCase):
    def setUp(self):
        self.work = tempfile.mkdtemp(prefix="adsos4-dl-test-")
        self.addCleanup(shutil.rmtree, self.work, True)
        self.log = []

    def downloader(self, schedule, url="https://dist.example/base/4.0.0/", layout="object", **kw):
        downloader = inst.Downloader(url, layout, connection_factory=fake_factory(schedule, self.log), **kw)
        return downloader

    def test_base_url_validation_before_any_connection(self):
        credentialed = "https://test-user:" + secrets.token_urlsafe(12) + "@dist.example/x/"
        for bad in ("http://dist.example/x/", "https://dist.example/x/?q=1",
                    credentialed, "https://dist.example/../x/",
                    "https://dist.example/x/#f", "", "ftp://dist.example/x/"):
            with self.subTest(bad):
                calls = []
                with self.assertRaises(inst.Refused):
                    inst.Downloader(bad, "object", connection_factory=fake_factory({}, calls))
                self.assertEqual(calls, [])

    def test_relative_url_layouts(self):
        object_downloader = self.downloader({})
        self.assertEqual(object_downloader.relative_url("candidate/bin/adsos4-agent"),
                         "/base/4.0.0/candidate/bin/adsos4-agent")
        self.assertEqual(object_downloader.relative_url("policy.json"), "/base/4.0.0/policy.json")
        github = self.downloader({}, url="https://dist.example/o/r/releases/download/tag-1/")
        github.layout = "github"
        self.assertEqual(github.relative_url("candidate/bin/adsos4-agent"),
                         "/o/r/releases/download/tag-1/bin__adsos4-agent")
        self.assertEqual(github.relative_url("candidate/candidate.dsse.json"),
                         "/o/r/releases/download/tag-1/candidate.dsse.json")

    def test_success_download_and_digest(self):
        body = b"exact-bytes"
        downloader = self.downloader({"/base/4.0.0/x": [FakeResponse(200, body,
                                                                      {"Content-Length": str(len(body))})]})
        dest = os.path.join(self.work, "x")
        total = downloader.fetch("x", dest, 1 << 20, expected_size=len(body),
                                 expected_sha="sha256:" + hashlib.sha256(body).hexdigest())
        self.assertEqual(total, len(body))
        self.assertEqual(open(dest, "rb").read(), body)
        self.assertEqual(stat.S_IMODE(os.stat(dest).st_mode), 0o600)

    def test_interruption_retries_and_recovers(self):
        body = b"full-payload-bytes"
        partial = body[:5]
        schedule = {"/base/4.0.0/x": [
            FakeResponse(200, partial, {"Content-Length": str(len(body))}, fail_after=1),
            FakeResponse(200, body, {"Content-Length": str(len(body))}),
        ]}
        downloader = self.downloader(schedule, attempts=3, sleeper=lambda _s: None)
        dest = os.path.join(self.work, "x")
        downloader.fetch("x", dest, 1 << 20, expected_size=len(body),
                         expected_sha="sha256:" + hashlib.sha256(body).hexdigest())
        self.assertEqual(open(dest, "rb").read(), body)

    def test_persistent_interruption_never_leaves_a_file(self):
        body = b"full-payload-bytes"
        schedule = {"/base/4.0.0/x": [
            FakeResponse(200, body[:3], {"Content-Length": str(len(body))}, fail_after=1),
            FakeResponse(200, body[:3], {"Content-Length": str(len(body))}, fail_after=1),
            FakeResponse(200, body[:3], {"Content-Length": str(len(body))}, fail_after=1),
        ]}
        downloader = self.downloader(schedule, attempts=3, sleeper=lambda _s: None)
        dest = os.path.join(self.work, "x")
        with self.assertRaises(inst.Refused):
            downloader.fetch("x", dest, 1 << 20, expected_size=len(body))
        self.assertFalse(os.path.exists(dest))

    def test_digest_mismatch_is_fatal_and_never_retried(self):
        body = b"wrong-bytes"
        schedule = {"/base/4.0.0/x": [
            FakeResponse(200, body, {"Content-Length": str(len(body))}),
            FakeResponse(200, body, {"Content-Length": str(len(body))}),
        ]}
        downloader = self.downloader(schedule, sleeper=lambda _s: None)
        dest = os.path.join(self.work, "x")
        with self.assertRaises(inst.Refused):
            downloader.fetch("x", dest, 1 << 20,
                             expected_sha="sha256:" + "0" * 64)
        self.assertEqual(len(downloader.connection_factory.created), 1)

    def test_redirect_and_error_status_refused(self):
        for status in (301, 302, 403, 404):
            with self.subTest(status):
                schedule = {"/base/4.0.0/x": [FakeResponse(status, b"")]}
                downloader = self.downloader(schedule)
                with self.assertRaises(inst.Refused):
                    downloader.fetch("x", os.path.join(self.work, "x"), 1 << 20)

    def test_undeclared_length_and_oversize_refused(self):
        schedule = {"/base/4.0.0/x": [FakeResponse(200, b"abc", {})]}
        downloader = self.downloader(schedule)
        with self.assertRaises(inst.Refused):
            downloader.fetch("x", os.path.join(self.work, "x"), 1 << 20)
        schedule = {"/base/4.0.0/x": [FakeResponse(200, b"abc", {"Content-Length": "3"})]}
        downloader = self.downloader(schedule)
        with self.assertRaises(inst.Refused):
            downloader.fetch("x", os.path.join(self.work, "x"), 2)


class GuardsTest(unittest.TestCase):
    def test_check_target_path(self):
        good = inst.check_target_path("/var/lib/adsos4/agent", "state directory")
        self.assertEqual(good, "/var/lib/adsos4/agent")
        for bad in ("relative/path", "/var/lib/adsos4/agent/", "/var/lib/adsos-agent/x",
                    "/var/lib/adsos-agent3/x", "/var/lib/rancher/k3s/x", "/var/lib/k3s",
                    "/usr/local/bin/adsos-agent", "/", "/var", "/tmp"):
            with self.subTest(bad):
                with self.assertRaises(inst.Refused):
                    inst.check_target_path(bad, "state directory")
        with self.assertRaises(inst.Refused):
            inst.check_target_path("/usr/local/bin/other", "agent binary path", "adsos4-agent")
        self.assertEqual(inst.check_target_path("/usr/local/bin/adsos4-agent",
                                                "agent binary path", "adsos4-agent"),
                         "/usr/local/bin/adsos4-agent")

    def test_check_origin(self):
        inst.check_origin("https://website.example", "site")
        inst.check_origin("https://website.example:8443", "site")
        credentialed = "https://test-user:" + secrets.token_urlsafe(12) + "@website.example"
        for bad in ("http://website.example", "https://website.example/path",
                    "https://website.example/?x=1", "", credentialed):
            with self.subTest(bad):
                with self.assertRaises(inst.Refused):
                    inst.check_origin(bad, "site")

    def test_check_private_ticket_never_reads_contents(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-ticket-") as work:
            path = os.path.join(work, "ticket")
            with open(path, "w") as handle:
                handle.write("SECRET-TICKET-BYTES")
            os.chmod(path, 0o600)
            self.assertEqual(inst.check_private_ticket(path), path)
            os.chmod(path, 0o644)
            with self.assertRaises(inst.Refused):
                inst.check_private_ticket(path)
            os.chmod(path, 0o600)
            os.symlink(path, path + "-link")
            with self.assertRaises(inst.Refused):
                inst.check_private_ticket(path + "-link")
            with self.assertRaises(inst.Refused):
                inst.check_private_ticket("relative-ticket")

    def test_check_display_name(self):
        inst.check_display_name("node-01_CN")
        inst.check_display_name("a" * 64)
        for bad in ("", "a" * 65, "a" * 101, "has space", "sl/ash"):
            with self.subTest(bad):
                with self.assertRaises(inst.Refused):
                    inst.check_display_name(bad)
        with self.assertRaises(inst.Refused) as ctx:
            inst.check_display_name("北京节点-01")
        msg = str(ctx.exception)
        self.assertIn("[A-Za-z0-9_-]{1,64}", msg)
        self.assertIn("portal", msg.lower())
        self.assertIn("chinese", msg.lower())


class FakeRunner:
    """Scripted stand-in for CommandRunner: records argv, returns canned results."""

    def __init__(self, script, identities=None):
        self.script = list(script)
        self.executed = []
        self.identities = list(identities if identities is not None else [
            {"active": False, "pid": 0},
            {"active": False, "pid": 0},
            {"active": True, "pid": 123, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
        ])

    def service_identity(self, opts, allow_absent=False):
        if not self.identities:
            raise AssertionError("unexpected service identity inspection")
        return self.identities.pop(0)

    def run(self, argv):
        self.executed.append(list(argv))
        if not self.script:
            return 1, "no scripted result for " + argv[0]
        return self.script.pop(0)


def chain_report():
    return {"installed": True, "ready": False, "notes": [], "steps": {
        "install_binary": {"sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
    }}


class ChainTest(unittest.TestCase):
    def binary(self):
        return "/usr/local/bin/adsos4-agent"

    def opts(self, **overrides):
        opts = {
            "state_dir": "/var/lib/adsos4/agent", "binary_path": self.binary(),
            "site": "https://website.example", "ticket_file": "/private/ticket",
            "site_ca_file": "/private/site-ca.pem", "node_api_origin": "",
            "node_api_ca_file": "", "action_keys_file": "", "panel_origin": "",
            "panel_ca_file": "", "name": "node-01",
        }
        opts.update(overrides)
        return opts

    def args(self, no_start=False):
        return type("Args", (), {"no_start": no_start})()

    def script(self, active=True):
        enroll = json.dumps({"registration_state": "registered", "fingerprint": "fp",
                             "registration_snapshot": {"node_id": "nd_" + "A" * 26}})
        bootstrap = json.dumps({"certificate_saved": True, "material_version": 3,
                                "material_unavailable": False})
        install = '{"service":"adsos4-agent.service","node_wire":true,"installed":true,"started":false}'
        status = json.dumps({"registration_state": "registered", "fingerprint": "fp",
                             "registration_snapshot": {"node_id": "nd_" + "A" * 26},
                             "control_connection": "configured_unverified"})
        return [(0, enroll), (0, bootstrap), (0, install),
                (0, ""), (0, "active" if active else "inactive"), (0, status)]

    def test_normal_chain_node_wire(self):
        runner = FakeRunner(self.script())
        report = chain_report()
        inst._install_chain(self.opts(), self.args(), runner, report)
        executed = runner.executed
        self.assertEqual(executed[0][:2], [self.binary(), "enroll"])
        self.assertIn("--ticket-file", executed[0])
        self.assertNotIn("--action-keys-file", executed[2])
        self.assertIn("--node-wire", executed[2])
        self.assertEqual(executed[3], ["systemctl", "start", "adsos4-agent.service"])
        self.assertEqual(executed[4], ["systemctl", "is-active", "adsos4-agent.service"])
        self.assertTrue(report["ready"])
        self.assertEqual(report["node_id"], "nd_" + "A" * 26)
        joined = json.dumps(report)
        self.assertNotIn("healthy", joined.replace("no healthy", ""))
        # The ticket path is passed to the Agent binary, but the ticket bytes never are.
        self.assertTrue(all("SECRET" not in " ".join(argv) for argv in executed))

    def test_material_unavailable_is_not_ready(self):
        script = self.script()
        script[1] = (0, json.dumps({"certificate_saved": True, "material_unavailable": True,
                                    "material_version": 0}))
        runner = FakeRunner(script)
        report = chain_report()
        inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertFalse(report["ready"])
        self.assertNotIn("install_service", report["steps"])
        # No service install and no start happened after a not-ready bootstrap.
        self.assertFalse(any(argv[0] == "systemctl" for argv in runner.executed))
        self.assertTrue(any("NOT ready" in note for note in report["notes"]))

    def test_foundation_pin_uses_node_wire_and_starts_execution(self):
        script = self.script()
        script[1] = (0, json.dumps({"certificate_saved": True, "material_unavailable": True,
                                    "material_version": 0, "node_api_saved": True,
                                    "action_keys_saved": True}))
        runner = FakeRunner(script)
        report = chain_report()
        opts = self.opts(node_api_origin="https://node.example:9443",
                         node_api_ca_file="/private/node-ca.pem",
                         action_keys_file="/private/action-keys.pem")
        inst._install_chain(opts, self.args(), runner, report)
        self.assertIn("--action-keys-file", runner.executed[1])
        self.assertIn("--node-api-origin", runner.executed[1])
        self.assertIn("--node-wire", runner.executed[2])
        self.assertNotIn("--action-keys-file", runner.executed[2])
        self.assertTrue(report["foundation_action_key_pinned"])
        self.assertTrue(report["service_execution_enabled"])
        self.assertTrue(report["ready"])

    def test_foundation_pin_requires_agent_confirmation(self):
        opts = self.opts(node_api_origin="https://node.example:9443",
                         node_api_ca_file="/private/node-ca.pem",
                         action_keys_file="/private/action-keys.pem")
        confirmed = {"certificate_saved": True, "material_unavailable": True,
                     "material_version": 0, "node_api_saved": True, "action_keys_saved": True}
        for field in confirmed:
            for value in (None, False if field != "material_version" else 1):
                with self.subTest(field=field, value=value):
                    result = dict(confirmed)
                    if value is None:
                        del result[field]
                    else:
                        result[field] = value
                    script = self.script()
                    script[1] = (0, json.dumps(result))
                    runner = FakeRunner(script)
                    with self.assertRaisesRegex(inst.Refused, "did not confirm the foundation action-key pin"):
                        inst._install_chain(opts, self.args(), runner, chain_report())
                    self.assertEqual(len(runner.executed), 2)
                    self.assertFalse(any(argv[1:2] == ["install-service"] for argv in runner.executed))

    def test_observation_only_confirms_agent_started_not_execution_ready(self):
        script = self.script()
        script[1] = (0, json.dumps({"certificate_reused": True, "material_version": 0,
                                    "material_unavailable": False, "node_api_saved": True,
                                    "observe_only": True}))
        runner = FakeRunner(script)
        report = chain_report()
        inst._install_chain(self.opts(observe_only=True), self.args(), runner, report)
        self.assertIn("--observe-only", runner.executed[1])
        self.assertIn("--observe-only", runner.executed[2])
        self.assertTrue(report["agent_started"])
        self.assertFalse(report["service_execution_enabled"])
        self.assertFalse(report["ready"])

    def test_observation_only_rejects_a_legacy_candidate_result(self):
        runner = FakeRunner(self.script())
        with self.assertRaisesRegex(inst.Refused, "did not confirm observation-only"):
            inst._install_chain(self.opts(observe_only=True), self.args(), runner, chain_report())
        self.assertEqual(len(runner.executed), 2)

    def test_enroll_failure_stops_the_chain(self):
        script = self.script()
        script[0] = (1, "Agent registration failed; keep the existing key and retry")
        runner = FakeRunner(script)
        report = chain_report()
        with self.assertRaises(inst.Refused):
            inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertEqual(len(runner.executed), 1)

    def test_manual_mode_argv(self):
        runner = FakeRunner(self.script())
        report = chain_report()
        opts = self.opts(action_keys_file="/etc/adsos4-agent/action-keys.pem")
        inst._install_chain(opts, self.args(no_start=True), runner, report)
        self.assertNotIn("--action-keys-file", runner.executed[1])
        self.assertIn("--action-keys-file", runner.executed[2])
        self.assertNotIn("--node-wire", runner.executed[2])
        self.assertFalse(any(argv == ["systemctl", "start", "adsos4-agent.service"]
                             for argv in runner.executed))
        self.assertFalse(report["ready"])

    def test_inactive_service_is_reported_not_claimed(self):
        runner = FakeRunner(self.script(active=False))
        report = chain_report()
        inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertTrue(report["steps"]["start"]["started"] is False)
        self.assertTrue(any("did not reach active" in note for note in report["notes"]))

    def paused_script(self, active=True):
        script = self.script(active=active)
        script.insert(1, (0, ""))
        return script

    def old(self):
        return {"active": True, "pid": 122, "sha256": "sha256:" + "0" * 64}

    def new(self):
        return {"active": True, "pid": 123, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()}

    def stopped(self):
        return {"active": False, "pid": 0}

    def test_upgrade_stops_the_daemon_before_bootstrap_and_starts_the_verified_binary(self):
        runner = FakeRunner(self.paused_script(), identities=[
            self.old(), self.stopped(), self.stopped(), self.new()])
        report = chain_report()
        inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertEqual(runner.executed[0][1], "enroll")
        self.assertEqual(runner.executed[1], ["systemctl", "stop", inst.SERVICE_NAME])
        self.assertEqual(runner.executed[2][1], "bootstrap")
        self.assertEqual(runner.executed[4], ["systemctl", "start", inst.SERVICE_NAME])
        self.assertFalse(any(argv[1:2] == ["restart"] for argv in runner.executed))
        self.assertEqual(report["steps"]["pause"]["stopped_pid"], 122)
        self.assertEqual(report["steps"]["start"]["running_sha256"], self.new()["sha256"])
        self.assertNotIn("resume_after_incomplete_upgrade", report["steps"])
        self.assertTrue(report["ready"])

    def test_same_running_binary_reentry_bootstraps_after_stop(self):
        runner = FakeRunner(self.paused_script(), identities=[
            self.new(), self.stopped(), self.stopped(), self.new()])
        report = chain_report()
        inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertEqual(runner.executed[1], ["systemctl", "stop", inst.SERVICE_NAME])
        self.assertEqual(runner.executed[4], ["systemctl", "start", inst.SERVICE_NAME])
        self.assertTrue(report["ready"])

    def test_bootstrap_failure_after_stop_starts_the_service_once_without_claiming_success(self):
        script = self.paused_script()
        script[2] = (1, "Agent bootstrap failed")
        script = script[:3] + [(0, "")]
        runner = FakeRunner(script, identities=[self.old(), self.stopped()])
        report = chain_report()
        with self.assertRaisesRegex(inst.Refused, "bootstrap failed"):
            inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertEqual(runner.executed[-1], ["systemctl", "start", inst.SERVICE_NAME])
        self.assertEqual(sum(argv[:2] == ["systemctl", "start"] for argv in runner.executed), 1)
        self.assertEqual(report["steps"]["resume_after_incomplete_upgrade"], {"exit_code": 0})
        self.assertFalse(report["ready"])

    def test_material_unavailable_after_stop_restores_the_service(self):
        script = self.paused_script()
        script[2] = (0, json.dumps({"certificate_saved": True, "material_unavailable": True,
                                    "material_version": 0}))
        script = script[:3] + [(0, "")]
        runner = FakeRunner(script, identities=[self.old(), self.stopped()])
        report = chain_report()
        inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertEqual(runner.executed[-1], ["systemctl", "start", inst.SERVICE_NAME])
        self.assertIn("resume_after_incomplete_upgrade", report["steps"])
        self.assertFalse(report["ready"])

    def test_no_start_never_stops_a_running_agent(self):
        runner = FakeRunner(self.script(), identities=[self.old()])
        with self.assertRaisesRegex(inst.Refused, "--no-start"):
            inst._install_chain(self.opts(), self.args(no_start=True), runner, chain_report())
        self.assertEqual(len(runner.executed), 1)

    def test_agent_still_active_after_stop_never_bootstraps(self):
        script = self.paused_script()[:2] + [(0, "")]
        runner = FakeRunner(script, identities=[self.old(), self.old()])
        report = chain_report()
        with self.assertRaisesRegex(inst.Refused, "did not stop"):
            inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertFalse(any(argv[1:2] == ["bootstrap"] for argv in runner.executed))

    def test_active_but_old_binary_after_start_is_not_success(self):
        runner = FakeRunner(self.paused_script(), identities=[
            self.old(), self.stopped(), self.stopped(), self.old()])
        report = chain_report()
        with self.assertRaisesRegex(inst.Refused, "verified binary"):
            inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertFalse(report["ready"])
        self.assertNotIn("resume_after_incomplete_upgrade", report["steps"])

    def test_failed_upgrade_start_has_no_second_activation_attempt(self):
        script = self.paused_script()
        script[4] = (1, "start refused")
        runner = FakeRunner(script, identities=[self.old(), self.stopped(), self.stopped()])
        report = chain_report()
        with self.assertRaises(inst.Refused):
            inst._install_chain(self.opts(), self.args(), runner, report)
        self.assertEqual(runner.executed[4], ["systemctl", "start", inst.SERVICE_NAME])
        self.assertEqual(len(runner.executed), 5)
        self.assertFalse(report["ready"])

    def test_unverified_service_identity_never_triggers_activation(self):
        runner = FakeRunner(self.script())
        with patch.object(runner, "service_identity", side_effect=inst.Refused("identity refused")):
            with self.assertRaises(inst.Refused):
                inst._install_chain(self.opts(), self.args(), runner, chain_report())
        self.assertEqual(len(runner.executed), 1)
        self.assertFalse(any(argv[0] == "systemctl" for argv in runner.executed))


class ServiceIdentityTest(unittest.TestCase):
    def test_reads_a_real_process_executable_without_running_systemd(self):
        executable = os.path.realpath("/usr/bin/python3")
        with tempfile.TemporaryDirectory(prefix="adsos4-process-") as work:
            process = subprocess.Popen(
                [executable, "-u", "-c", "import sys; print('ready'); sys.stdin.read()", "--state-dir", work],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                self.assertEqual(process.stdout.readline(), b"ready\n")
                opts = {"binary_path": executable, "state_dir": work}
                identity = inst.agent_process_identity(process.pid, opts)
                with open(executable, "rb") as handle:
                    expected = "sha256:" + hashlib.sha256(handle.read()).hexdigest()
                self.assertEqual(identity["sha256"], expected)
                with self.assertRaises(inst.Refused):
                    inst.agent_process_identity(process.pid, dict(opts, state_dir=work + "-other"))
                with self.assertRaises(inst.Refused):
                    inst.agent_process_identity(process.pid, dict(opts, binary_path=work + "/adsos4-agent"))
            finally:
                process.communicate(timeout=10)

    def test_deleted_old_executable_is_detected_when_disk_already_contains_candidate(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-proc-fixture-") as work:
            binary = os.path.join(work, "adsos4-agent")
            retained = binary + " (deleted)"
            for path, content in ((binary, BINARY), (retained, b"old Agent")):
                with open(path, "wb") as handle:
                    handle.write(content)
                os.chmod(path, 0o755)
            process = os.path.join(work, "123")
            os.mkdir(process)
            os.symlink(retained, os.path.join(process, "exe"))
            opts = {"binary_path": binary, "state_dir": os.path.join(work, "state")}
            with open(os.path.join(process, "cmdline"), "wb") as handle:
                handle.write(("\0".join([binary, "run", "--state-dir", opts["state_dir"]]) + "\0").encode())
            root_owned = type("Info", (), {"st_mode": stat.S_IFREG | 0o755, "st_uid": 0})()
            with patch.object(inst.os, "fstat", return_value=root_owned):
                actual = inst.agent_process_identity(123, opts, proc_root=work)
            self.assertEqual(actual["sha256"], "sha256:" + hashlib.sha256(b"old Agent").hexdigest())
            self.assertNotEqual(actual["sha256"], "sha256:" + hashlib.sha256(BINARY).hexdigest())

    def test_service_inspection_refuses_malformed_transitioning_or_changed_pid(self):
        opts = {"binary_path": "/usr/local/bin/adsos4-agent", "state_dir": "/var/lib/adsos4/agent"}
        runner = inst.CommandRunner()
        loaded = lambda state, pid: "LoadState=loaded\nActiveState=%s\nMainPID=%s\n" % (state, pid)
        cases = [
            [(1, "")],
            [(0, loaded("active", "0"))],
            [(0, loaded("inactive", "123"))],
            [(0, loaded("activating", "123"))],
            [(0, loaded("active", "123") + "MainPID=123\n")],
            [(0, loaded("active", "123")), (0, loaded("active", "124"))],
        ]
        for responses in cases:
            with self.subTest(responses=responses), patch.object(runner, "run", side_effect=responses), \
                    patch.object(inst, "agent_process_identity", return_value={"active": True, "pid": 123, "sha256": "sha256:" + "0" * 64}):
                with self.assertRaises(inst.Refused):
                    runner.service_identity(opts)
        with patch.object(runner, "run", return_value=(0, loaded("inactive", "0"))):
            self.assertEqual(runner.service_identity(opts), {"active": False, "pid": 0})
        absent = "LoadState=not-found\nActiveState=inactive\nMainPID=0\n"
        with patch.object(runner, "run", side_effect=[(1, absent), (1, absent)]):
            self.assertEqual(runner.service_identity(opts, allow_absent=True), {"active": False, "pid": 0})
        with patch.object(runner, "run", side_effect=[(1, absent)]):
            with self.assertRaises(inst.Refused):
                runner.service_identity(opts)


class RunInstallTest(unittest.TestCase):
    def namespace(self, work, **overrides):
        policy_path = os.path.join(work, "policy.json")
        ticket = os.path.join(work, "ticket")
        with open(ticket, "w") as handle:
            handle.write("ticket")
        os.chmod(ticket, 0o600)
        args = type("Args", (), {
            "policy": policy_path, "distribution_url": "https://dist.example/dev/cluster-agent/cluster-agent/4.0.0/",
            "layout": "object", "dist_ca_file": "", "site": "https://website.example",
            "ticket_file": ticket, "name": "node-01", "ca_file": "",
            "node_api_origin": "", "node_api_ca_file": "", "action_keys_file": "",
            "panel_origin": "", "panel_ca_file": "", "state_dir": os.path.join(work, "state"),
            "binary_path": os.path.join(work, "bin", "adsos4-agent"),
            "download_root": os.path.join(work, "dl"), "no_start": False,
            "release_trust_file": os.path.join(work, "etc", "release-trust.json"),
        })()
        for key, value in overrides.items():
            setattr(args, key, value)
        return args

    def test_prevalidation_refuses_before_any_download_or_host_op(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-run-") as work:
            args = self.namespace(work, site="http://website.example")
            policy = operator_policy(expected_digest="sha256:" + "0" * 64,
                                     public_keys_spki_base64=["MCowBQYDK2VwAyEAGb+yEDB10atfS0aHqVywSxJQrVpw3Bpu+KL7SHvb+Ac="])
            with open(args.policy, "w") as handle:
                json.dump(policy, handle)
            calls = []
            original = inst.download_and_verify

            def recorded(*a, **kw):
                calls.append(1)
                raise AssertionError("download must not start after a failed validation")

            inst.download_and_verify = recorded
            try:
                with self.assertRaises(inst.Refused):
                    inst.run_install(args, lambda message: None)
            finally:
                inst.download_and_verify = original
            self.assertEqual(calls, [])
            self.assertFalse(os.path.exists(args.download_root))

    def test_full_chain_with_stubbed_download(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-run-") as work:
            key, spki, keyid = openssl_keypair(work)
            payload, digest = canonical_manifest_text()
            staging = os.path.join(work, "staging")
            candidate = os.path.join(staging, "candidate")
            os.makedirs(os.path.join(candidate, "bin"), exist_ok=True)
            with open(os.path.join(candidate, "candidate.dsse.json"), "w") as handle:
                handle.write(envelope_text(payload, key, keyid))
            with open(os.path.join(candidate, "bin", "adsos4-agent"), "wb") as handle:
                handle.write(BINARY)
            os.chmod(os.path.join(candidate, "bin", "adsos4-agent"), 0o755)
            args = self.namespace(work)
            policy = operator_policy(expected_digest=digest, public_keys_spki_base64=[spki])
            with open(args.policy, "w") as handle:
                json.dump(policy, handle)
            staged = {"staging": staging, "candidate_dir": candidate,
                      "binary_path": os.path.join(candidate, "bin", "adsos4-agent"),
                      "result": {"version": "4.0.0", "module_digest": digest},
                      "binary_sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()}
            runner = FakeRunner(self_chain_script(), identities=[
                {"active": False, "pid": 0},
                {"active": False, "pid": 0},
                {"active": False, "pid": 0},
                {"active": True, "pid": 123, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
            ])
            original_download, original_root = inst.download_and_verify, inst._require_root
            inst.download_and_verify = lambda *a, **kw: staged
            inst._require_root = lambda: None
            try:
                buffer = StringIO()
                with redirect_stdout(buffer):
                    report = inst.run_install(args, lambda message: None, runner=runner)
            finally:
                inst.download_and_verify, inst._require_root = original_download, original_root
            self.assertTrue(report["installed"] and report["ready"])
            self.assertTrue(os.path.exists(args.binary_path))
            self.assertEqual(open(args.binary_path, "rb").read(), BINARY)
            self.assertEqual(stat.S_IMODE(os.stat(args.binary_path).st_mode), 0o755)
            self.assertFalse(os.path.exists(staging))
            self.assertIn("--node-wire", runner.executed[2])
            pinned = json.loads(open(args.release_trust_file, "rb").read())
            self.assertEqual(pinned, {"format": "adsos4.release-trust.v1", "environment": "development",
                                      "threshold": 1, "public_keys_spki_base64": [spki]})
            self.assertEqual(report["steps"]["release_trust"]["changed"], True)

    def test_mismatched_active_agent_is_refused_before_trust_or_binary_write(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-preflight-") as work:
            _, spki, _ = openssl_keypair(work)
            args = self.namespace(work)
            policy = operator_policy(expected_digest="sha256:" + "1" * 64,
                                     public_keys_spki_base64=[spki])
            with open(args.policy, "w") as handle:
                json.dump(policy, handle)
            os.makedirs(os.path.dirname(args.binary_path), exist_ok=True)
            with open(args.binary_path, "wb") as handle:
                handle.write(b"pre-existing executable")
            os.chmod(args.binary_path, 0o755)
            with open(args.binary_path, "rb") as handle:
                expected_existing = handle.read()
            staging = os.path.join(work, "staging")
            os.mkdir(staging)
            staged = {"staging": staging, "binary_path": os.path.join(staging, "agent"),
                      "result": {"version": "4.0.0", "module_digest": "sha256:" + "1" * 64},
                      "binary_sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()}

            class MismatchedRunner:
                def service_identity(self, opts, allow_absent=False):
                    raise inst.Refused("running Agent state directory differs")

                def run(self, argv):
                    raise AssertionError("must not run install steps after identity refusal")

            with patch.object(inst, "_require_root"), patch.object(inst, "download_and_verify", return_value=staged):
                with self.assertRaisesRegex(inst.Refused, "state directory differs"):
                    inst.run_install(args, lambda message: None, runner=MismatchedRunner())
            with open(args.binary_path, "rb") as handle:
                self.assertEqual(handle.read(), expected_existing)
            self.assertFalse(os.path.exists(args.release_trust_file))
            self.assertFalse(os.path.exists(staging))


class ReleaseTrustTest(unittest.TestCase):
    def test_pin_is_created_once_and_never_silently_replaced(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-trust-") as work:
            _, spki_a, _ = openssl_keypair(os.path.join(work))
            other = os.path.join(work, "other")
            os.mkdir(other)
            _, spki_b, _ = openssl_keypair(other)
            path = os.path.join(work, "etc", "adsos4", "release-trust.json")
            policy_a = operator_policy(expected_digest="sha256:" + "1" * 64, public_keys_spki_base64=[spki_a])
            self.assertEqual(inst.persist_release_trust(policy_a, path), {"path": path, "changed": True})
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
            first = open(path, "rb").read()
            self.assertTrue(first.endswith(b"\n"))
            # Same keys, different release digest: the pin is about keys, so it is unchanged.
            policy_a2 = operator_policy(expected_digest="sha256:" + "2" * 64, public_keys_spki_base64=[spki_a])
            self.assertEqual(inst.persist_release_trust(policy_a2, path)["changed"], False)
            policy_b = operator_policy(expected_digest="sha256:" + "1" * 64, public_keys_spki_base64=[spki_b])
            with self.assertRaises(inst.Refused):
                inst.persist_release_trust(policy_b, path)
            policy_ab = operator_policy(expected_digest="sha256:" + "1" * 64,
                                        public_keys_spki_base64=[spki_b, spki_a])
            with self.assertRaises(inst.Refused):
                inst.persist_release_trust(policy_ab, path)
            self.assertEqual(open(path, "rb").read(), first)
            self.assertEqual(sorted(os.listdir(os.path.dirname(path))), ["release-trust.json"])

    def test_unsafe_existing_pins_are_refused(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-trust-") as work:
            _, spki, _ = openssl_keypair(work)
            policy = operator_policy(expected_digest="sha256:" + "1" * 64, public_keys_spki_base64=[spki])
            path = os.path.join(work, "pin", "release-trust.json")
            inst.persist_release_trust(policy, path)
            os.chmod(path, 0o666)
            with self.assertRaises(inst.Refused):
                inst.persist_release_trust(policy, path)
            os.chmod(path, 0o644)
            link = os.path.join(work, "pin", "link.json")
            os.symlink(path, link)
            with self.assertRaises(inst.Refused):
                inst.persist_release_trust(policy, link)
            with self.assertRaises(inst.Refused):
                inst.persist_release_trust(policy, "relative/release-trust.json")


def self_chain_script():
    enroll = json.dumps({"registration_state": "registered", "fingerprint": "fp",
                         "registration_snapshot": {"node_id": "nd_" + "A" * 26}})
    bootstrap = json.dumps({"certificate_saved": True, "material_version": 3,
                            "material_unavailable": False})
    status = json.dumps({"registration_state": "registered",
                         "registration_snapshot": {"node_id": "nd_" + "A" * 26}})
    return [(0, enroll), (0, bootstrap), (0, "{}"), (0, ""), (0, "active"), (0, status)]


@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
class RealTLSDownloadTest(unittest.TestCase):
    """Real TLS loopback: an actual https server, actual http.client download,
    explicit pinned CA, then full verification. No install happens."""

    @classmethod
    def setUpClass(cls):
        work = tempfile.mkdtemp(prefix="adsos4-tls-")
        cls.work = work
        ca_key, ca_pem = os.path.join(work, "ca.key"), os.path.join(work, "ca.pem")
        srv_key, srv_csr = os.path.join(work, "srv.key"), os.path.join(work, "srv.csr")
        srv_pem = os.path.join(work, "srv.pem")
        ext = os.path.join(work, "ext.cnf")
        run = lambda *args: subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, cwd=work)
        run("openssl", "req", "-x509", "-new", "-newkey", "ed25519", "-keyout", ca_key,
            "-out", ca_pem, "-days", "2", "-nodes", "-subj", "/CN=install-test-ca")
        run("openssl", "req", "-new", "-newkey", "ed25519", "-keyout", srv_key, "-out", srv_csr,
            "-nodes", "-subj", "/CN=127.0.0.1")
        with open(ext, "w") as handle:
            handle.write("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
                         "keyUsage=digitalSignature,keyEncipherment\n")
        run("openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_pem, "-CAkey", ca_key,
            "-CAcreateserial", "-out", srv_pem, "-days", "2", "-extfile", ext)
        cls.ca_pem = ca_pem

        key, spki, keyid = openssl_keypair(work)
        cls.keyid = keyid
        payload, digest = canonical_manifest_text()
        base_path = "/dev/cluster-agent/cluster-agent/4.0.0/"
        body_policy = json.dumps(operator_policy(expected_digest=digest,
                                                 public_keys_spki_base64=[spki])).encode()
        body_envelope = envelope_text(payload, key, keyid).encode()
        files = {base_path + "policy.json": body_policy,
                 base_path + "candidate/candidate.dsse.json": body_envelope,
                 base_path + "candidate/bin/adsos4-agent": BINARY}
        cls.policy = inst._strict_json(body_policy, "policy", inst.MAX_POLICY_BYTES,
                                       inst.POLICY_KEYS)

        import http.server
        import ssl
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = files.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(srv_pem, srv_key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        cls.server, cls.thread = server, thread
        cls.url = "https://127.0.0.1:%d%s" % (server.server_address[1], base_path)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        shutil.rmtree(cls.work, True)

    def test_real_https_channel_verifies(self):
        staged = inst.download_and_verify(self.policy, self.url, "object", self.ca_pem,
                                          os.path.join(self.work, "staging-root"), NOW,
                                          lambda message: None)
        try:
            self.assertTrue(staged["result"]["integrity_verified"])
            self.assertEqual(staged["result"]["signers"], [self.keyid])
            self.assertEqual(open(staged["binary_path"], "rb").read(), BINARY)
        finally:
            shutil.rmtree(staged["staging"])

    def test_real_https_rejects_untrusted_server_certificate(self):
        # A wrong hostname/CA binding must fail before any candidate is trusted.
        downloader = inst.Downloader(self.url.replace("127.0.0.1", "localhost"), "object",
                                     ca_file=self.ca_pem, attempts=1)
        with self.assertRaises(inst.Refused):
            downloader.fetch("policy.json", os.path.join(self.work, "never"),
                             inst.MAX_POLICY_BYTES)


class WirePolicyEqualityTest(unittest.TestCase):
    BASE = "/dev/cluster-agent/cluster-agent/4.0.0/"

    def test_distributed_policy_must_equal_pinned_policy(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-wire-") as work:
            key, spki, keyid = openssl_keypair(work)
            payload, digest = canonical_manifest_text()
            policy = operator_policy(expected_digest=digest, public_keys_spki_base64=[spki])
            mismatch = dict(policy, min_serial=2)
            schedule = {
                self.BASE + "policy.json": [FakeResponse(200, json.dumps(mismatch).encode(),
                                                         {"Content-Length": str(len(json.dumps(mismatch)))})],
            }
            original_downloader = inst.Downloader

            def swapped(url, layout, ca_file=None, **kw):
                return original_downloader(url, layout,
                                           connection_factory=fake_factory(schedule, []),
                                           sleeper=lambda _s: None, **kw)

            inst.Downloader = swapped
            try:
                with self.assertRaises(inst.Refused):
                    inst.download_and_verify(policy, "https://dist.example" + self.BASE, "object",
                                             None, work, NOW, lambda message: None)
            finally:
                inst.Downloader = original_downloader

    def test_full_download_and_verify_with_fake_channel(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-wire-") as work:
            key, spki, keyid = openssl_keypair(work)
            payload, digest = canonical_manifest_text()
            body_policy = json.dumps(operator_policy(expected_digest=digest,
                                                     public_keys_spki_base64=[spki])).encode()
            body_envelope = envelope_text(payload, key, keyid).encode()
            schedule = {
                self.BASE + "policy.json": [FakeResponse(200, body_policy,
                                                         {"Content-Length": str(len(body_policy))})],
                self.BASE + "candidate/candidate.dsse.json": [
                    FakeResponse(200, body_envelope, {"Content-Length": str(len(body_envelope))})],
                self.BASE + "candidate/bin/adsos4-agent": [
                    FakeResponse(200, BINARY, {"Content-Length": str(len(BINARY))})],
            }
            original_downloader = inst.Downloader

            def swapped(url, layout, ca_file=None, **kw):
                return original_downloader(url, layout,
                                           connection_factory=fake_factory(schedule, []),
                                           sleeper=lambda _s: None, **kw)

            inst.Downloader = swapped
            try:
                policy = inst._strict_json(body_policy, "policy", inst.MAX_POLICY_BYTES,
                                           inst.POLICY_KEYS)
                staged = inst.download_and_verify(policy, "https://dist.example" + self.BASE,
                                                  "object", None, os.path.join(work, "root"),
                                                  NOW, lambda message: None)
                self.assertTrue(staged["result"]["integrity_verified"])
                self.assertEqual(staged["binary_sha256"],
                                 "sha256:" + hashlib.sha256(BINARY).hexdigest())
                self.assertEqual(staged["result"]["signers"], [keyid])
                shutil.rmtree(staged["staging"])
            finally:
                inst.Downloader = original_downloader


class RebindArgumentTest(unittest.TestCase):
    def test_rebind_is_explicit_and_validated(self):
        opts = {"state_dir": "/s", "site": "https://site", "ticket_file": "/t", "name": "n", "site_ca_file": ""}
        self.assertNotIn("--rebind-node", inst.enroll_argv("/bin/a", opts))
        opts["rebind_node"] = inst.check_rebind_node("nd_OLD")
        self.assertEqual(inst.enroll_argv("/bin/a", opts)[-2:], ["--rebind-node", "nd_OLD"])
        for bad in ("nd OLD", "nd/OLD", "x" * 65, "--name"):
            with self.assertRaises(inst.Refused):
                inst.check_rebind_node(bad)


@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
class TicketlessInPlaceUpgradeTest(unittest.TestCase):
    def _seed_enrolled_state(self, state_dir, node_id="nd_" + "A" * 26, days=30, expired=False):
        os.makedirs(os.path.join(state_dir, "runtime"), mode=0o700, exist_ok=True)
        os.chmod(state_dir, 0o700)
        os.chmod(os.path.join(state_dir, "runtime"), 0o700)
        key_path = os.path.join(state_dir, "identity.key")
        subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                        "-out", key_path], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(key_path, 0o600)
        shutil.copyfile(key_path, os.path.join(state_dir, "runtime", "identity.key"))
        os.chmod(os.path.join(state_dir, "runtime", "identity.key"), 0o600)

        spki_der = subprocess.run(["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"],
                                  check=True, stdout=subprocess.PIPE).stdout
        fingerprint = "sha256:" + hashlib.sha256(spki_der).hexdigest()

        cert_path = os.path.join(state_dir, "runtime", "node.crt")
        csr_path = os.path.join(state_dir, "node.csr")
        subprocess.run(["openssl", "req", "-new", "-key", key_path, "-subj", "/CN=" + node_id, "-out", csr_path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "x509", "-req", "-in", csr_path, "-signkey", key_path,
                        "-days", str(days), "-out", cert_path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.unlink(csr_path)
        os.chmod(cert_path, 0o600)

        record = {
            "version": 1,
            "site": "https://website.example",
            "ticket_sha256": "0" * 64,
            "display_name": "node-01",
            "fingerprint": fingerprint,
            "state": "registered",
            "created_at": "2026-01-01T00:00:00Z",
            "completed_at": "2026-01-01T00:01:00Z",
            "registration_snapshot": {
                "node_id": node_id,
                "cluster_id": "cl_" + "B" * 26,
                "service": "ad-display",
                "revision": 1,
                "removed": False,
            },
        }
        reg_path = os.path.join(state_dir, "registration.json")
        with open(reg_path, "w") as handle:
            json.dump(record, handle)
        os.chmod(reg_path, 0o600)

        enr_path = os.path.join(state_dir, "runtime", "enrollment.json")
        with open(enr_path, "w") as handle:
            json.dump({"node_wire": True, "observe_only": False, "node_id": node_id,
                       "ticket_sha256": "0" * 64, "started_at": "2026-01-01T00:01:00Z"}, handle)
        os.chmod(enr_path, 0o600)
        return fingerprint

    def _stage_candidate(self, work, version="4.0.0"):
        key, spki, keyid = openssl_keypair(work)
        payload, digest = canonical_manifest_text(version=version)
        policy = operator_policy(expected_digest=digest, release_version=version, public_keys_spki_base64=[spki])
        staging = os.path.join(work, "staging-" + secrets.token_hex(4))
        candidate = build_candidate(staging, payload, key, keyid)
        return policy, {
            "staging": staging,
            "candidate_dir": candidate,
            "binary_path": os.path.join(candidate, "bin", "adsos4-agent"),
            "result": {"version": version, "module_digest": digest},
            "binary_sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest(),
        }, key, spki, keyid, payload

    def test_upgrade_subcommand_and_ticketless_install_restart_without_enroll_or_bootstrap(self):
        for mode in ("upgrade_cmd", "install_no_ticket"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory(prefix="adsos4-upg-") as work:
                state_dir = os.path.join(work, "var", "lib", "adsos4-agent")
                fp = self._seed_enrolled_state(state_dir)
                policy, staged, _, _, _, _ = self._stage_candidate(work)
                policy_path = os.path.join(work, "policy.json")
                with open(policy_path, "w") as handle:
                    json.dump(policy, handle)
                bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
                trust_path = os.path.join(work, "etc", "release-trust.json")
                unit_path = os.path.join(work, "etc", "adsos4-agent.service")
                os.makedirs(os.path.dirname(unit_path), exist_ok=True)
                with open(unit_path, "w") as handle:
                    handle.write("[Service]\nExecStart=%s run --state-dir %s --panel-origin https://panel.example --panel-ca-file %s\n" %
                                 (bin_path, state_dir, policy_path))

                argv = [
                    "upgrade" if mode == "upgrade_cmd" else "install",
                    "--policy", policy_path,
                    "--distribution-url", "https://dist.example/dev/cluster-agent/cluster-agent/4.0.0/",
                    "--layout", "object",
                    "--state-dir", state_dir,
                    "--binary-path", bin_path,
                    "--download-root", os.path.join(work, "dl"),
                    "--release-trust-file", trust_path,
                ]
                parsed = inst.build_parser().parse_args(argv)
                parsed.unit_path = unit_path

                status_json = json.dumps({
                    "registration_state": "registered",
                    "fingerprint": fp,
                    "registration_snapshot": {"node_id": "nd_" + "A" * 26},
                    "control_connection": "configured_unverified",
                    "agent_version": "4.0.0",
                    "mtls_cert_present": True,
                    "cert_expires_at": "2030-01-01T00:00:00Z",
                    "nodewire_tls_hot_reload_supported": True,
                    "action_keys_loaded": True,
                })
                runner = FakeRunner(
                    script=[(0, "{}"), (0, ""), (0, "active"), (0, status_json)],
                    identities=[
                        {"active": True, "pid": 111, "sha256": "sha256:" + "0" * 64},
                        {"active": True, "pid": 222, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
                    ],
                )
                now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
                with patch.object(inst, "_require_root"), patch.object(inst, "download_and_verify", return_value=staged):
                    buf = StringIO()
                    with redirect_stdout(buf):
                        report = inst.run_install(parsed, lambda _m: None, runner=runner, now_nanos=now_valid)
                self.assertTrue(report["installed"])
                self.assertTrue(report["upgraded"])
                self.assertTrue(report["ready"])
                self.assertTrue(report["seat_preserved"])
                self.assertTrue(report["mtls_cert_present"])
                self.assertTrue(report["systemd_active"])
                self.assertEqual(report["agent_version"], "4.0.0")
                with open(bin_path, "rb") as bin_fh:
                    self.assertEqual(bin_fh.read(), BINARY)
                self.assertEqual(stat.S_IMODE(os.stat(bin_path).st_mode), 0o755)
                # Must NEVER invoke enroll or bootstrap on ticketless in-place upgrade!
                self.assertFalse(any(cmd[1:2] in (["enroll"], ["bootstrap"]) for cmd in runner.executed))
                self.assertEqual(runner.executed[0][:2], [bin_path, "install-service"])
                self.assertIn("--panel-origin", runner.executed[0])
                self.assertEqual(runner.executed[1], ["systemctl", "restart", inst.SERVICE_NAME])

    def test_upgrade_with_version_flag_derives_site_url_and_verifies_pinned_release_trust(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-upg-ver-") as work:
            state_dir = os.path.join(work, "var", "lib", "adsos4-agent")
            fp = self._seed_enrolled_state(state_dir)
            policy, staged, key_pem, spki, keyid, payload = self._stage_candidate(work, version="4.0.1")
            shutil.rmtree(staged["staging"])
            trust_path = os.path.join(work, "etc", "release-trust.json")
            inst.persist_release_trust(policy, trust_path)
            # AGT-06: persist explicit distribution URL so upgrade reuses it without guessing a fallback URL.
            inst._persist_distribution_config(
                state_dir,
                "https://site.example/downloads/cluster-agent/cluster-agent/4.0.1/",
                "object",
            )

            base = "/downloads/cluster-agent/cluster-agent/4.0.1/"
            body_policy = json.dumps(policy).encode()
            body_env = envelope_text(payload, key_pem, keyid).encode()
            schedule = {
                base + "policy.json": [
                    FakeResponse(200, body_policy, {"Content-Length": str(len(body_policy))}),
                    FakeResponse(200, body_policy, {"Content-Length": str(len(body_policy))}),
                ],
                base + "candidate/candidate.dsse.json": [
                    FakeResponse(200, body_env, {"Content-Length": str(len(body_env))}),
                ],
                base + "candidate/bin/adsos4-agent": [
                    FakeResponse(200, BINARY, {"Content-Length": str(len(BINARY))}),
                ],
            }
            bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
            unit_path = os.path.join(work, "etc", "adsos4-agent.service")
            os.makedirs(os.path.dirname(unit_path), exist_ok=True)
            with open(unit_path, "w") as handle:
                handle.write("[Service]\nExecStart=%s run --state-dir %s\n" % (bin_path, state_dir))

            parsed = inst.build_parser().parse_args([
                "upgrade", "--version", "4.0.1",
                "--state-dir", state_dir,
                "--binary-path", bin_path,
                "--download-root", os.path.join(work, "dl"),
                "--release-trust-file", trust_path,
            ])
            parsed.unit_path = unit_path
            status_json = json.dumps({
                "registration_state": "registered",
                "fingerprint": fp,
                "registration_snapshot": {"node_id": "nd_" + "A" * 26},
                "control_connection": "configured_unverified",
                "agent_version": "4.0.1",
                "mtls_cert_present": True,
                "cert_expires_at": "2030-01-01T00:00:00Z",
                "nodewire_tls_hot_reload_supported": True,
                "action_keys_loaded": True,
            })
            runner = FakeRunner(
                script=[(0, "{}"), (0, ""), (0, "active"), (0, status_json)],
                identities=[
                    {"active": True, "pid": 10, "sha256": "sha256:" + "0" * 64},
                    {"active": True, "pid": 20, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
                ],
            )
            original_downloader = inst.Downloader

            def swapped(url, layout, ca_file=None, **kw):
                return original_downloader(url, layout, connection_factory=fake_factory(schedule, []),
                                           sleeper=lambda _s: None, **kw)

            inst.Downloader = swapped
            try:
                now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
                with patch.object(inst, "_require_root"):
                    buf = StringIO()
                    with redirect_stdout(buf):
                        report = inst.run_upgrade(parsed, lambda _m: None, runner=runner, now_nanos=now_valid)
                self.assertEqual(report["agent_version"], "4.0.1")
                self.assertTrue(report["seat_preserved"])
                self.assertTrue(report["mtls_cert_present"])
                self.assertTrue(report["ready"])
            finally:
                inst.Downloader = original_downloader

    def test_upgrade_rejects_version_policy_mismatch_and_post_upgrade_verification_failures(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-upg-bad-") as work:
            state_dir = os.path.join(work, "var", "lib", "adsos4-agent")
            fp = self._seed_enrolled_state(state_dir)
            policy, staged, _, _, _, _ = self._stage_candidate(work, version="4.0.0")
            policy_path = os.path.join(work, "policy.json")
            with open(policy_path, "w") as handle:
                json.dump(policy, handle)
            bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
            trust_path = os.path.join(work, "etc", "release-trust.json")
            unit_path = os.path.join(work, "etc", "adsos4-agent.service")
            os.makedirs(os.path.dirname(unit_path), exist_ok=True)
            with open(unit_path, "w") as handle:
                handle.write("[Service]\nExecStart=%s run --state-dir %s\n" % (bin_path, state_dir))

            now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
            # 1. --version disagrees with --policy -> refused before download
            mismatch_args = inst.build_parser().parse_args([
                "upgrade", "--version", "4.0.9", "--policy", policy_path,
                "--state-dir", state_dir, "--binary-path", bin_path,
            ])
            with patch.object(inst, "_require_root"):
                with self.assertRaisesRegex(inst.Refused, "does not match"):
                    inst.run_upgrade(mismatch_args, lambda _m: None, now_nanos=now_valid)

            # 2. Post-upgrade status failures (wrong agent_version, wrong fingerprint, missing mTLS cert)
            bad_statuses = [
                ("agent_version", {"registration_state": "registered", "fingerprint": fp, "registration_snapshot": {"node_id": "nd_" + "A" * 26}, "agent_version": "4.0.9", "mtls_cert_present": True, "cert_expires_at": "2030-01-01T00:00:00Z"}),
                ("fingerprint", {"registration_state": "registered", "fingerprint": "sha256:" + "f" * 64, "registration_snapshot": {"node_id": "nd_" + "A" * 26}, "agent_version": "4.0.0", "mtls_cert_present": True, "cert_expires_at": "2030-01-01T00:00:00Z"}),
                ("mTLS certificate absent", {"registration_state": "registered", "fingerprint": fp, "registration_snapshot": {"node_id": "nd_" + "A" * 26}, "agent_version": "4.0.0", "mtls_cert_present": False}),
            ]
            for regex, bad_status in bad_statuses:
                with self.subTest(case=regex):
                    parsed = inst.build_parser().parse_args([
                        "upgrade", "--version", "4.0.0", "--policy", policy_path,
                        "--distribution-url", "https://dist.example/dev/cluster-agent/cluster-agent/4.0.0/",
                        "--state-dir", state_dir, "--binary-path", bin_path,
                        "--download-root", os.path.join(work, "dl"), "--release-trust-file", trust_path,
                    ])
                    parsed.unit_path = unit_path
                    staged_copy = copy.deepcopy(staged)
                    runner = FakeRunner(
                        script=[(0, "{}"), (0, ""), (0, "active"), (0, json.dumps(bad_status)), (0, ""), (0, "")],
                        identities=[
                            {"active": True, "pid": 1, "sha256": "sha256:" + "0" * 64},
                            {"active": True, "pid": 2, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
                        ],
                    )
                    with patch.object(inst, "_require_root"), patch.object(inst, "download_and_verify", return_value=staged_copy), patch.object(inst.shutil, "rmtree"):
                        with self.assertRaisesRegex(inst.Refused, regex):
                            inst.run_upgrade(parsed, lambda _m: None, runner=runner, now_nanos=now_valid)
            shutil.rmtree(staged["staging"], ignore_errors=True)

    def test_unenrolled_or_expired_cert_fails_closed_without_ticket_before_download(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-upg-neg-") as work:
            policy, staged, _, _, _, _ = self._stage_candidate(work)
            shutil.rmtree(staged["staging"])
            policy_path = os.path.join(work, "policy.json")
            with open(policy_path, "w") as handle:
                json.dump(policy, handle)

            # 1. Missing registration.json -> fails closed before download!
            empty_state = os.path.join(work, "empty-state")
            parsed_missing = inst.build_parser().parse_args([
                "install", "--policy", policy_path,
                "--distribution-url", "https://dist.example/dev/cluster-agent/cluster-agent/4.0.0/",
                "--layout", "object", "--state-dir", empty_state,
                "--binary-path", os.path.join(work, "bin", "adsos4-agent"),
            ])
            dl_calls = []
            with patch.object(inst, "_require_root"), \
                    patch.object(inst, "download_and_verify", side_effect=lambda *a, **k: dl_calls.append(1)):
                with self.assertRaisesRegex(inst.Refused, "ticket-file"):
                    inst.run_install(parsed_missing, lambda _m: None)
            self.assertEqual(dl_calls, [])

            # 2. Enrolled state with expired node.crt -> fails closed before download!
            exp_state = os.path.join(work, "exp-state")
            self._seed_enrolled_state(exp_state, days=1)
            future_nanos = int((datetime.now(timezone.utc).timestamp() + 5 * 86400)) * 10 ** 9
            parsed_exp = inst.build_parser().parse_args([
                "upgrade", "--policy", policy_path,
                "--distribution-url", "https://dist.example/dev/cluster-agent/cluster-agent/4.0.0/",
                "--layout", "object", "--state-dir", exp_state,
                "--binary-path", os.path.join(work, "bin", "adsos4-agent"),
            ])
            with patch.object(inst, "_require_root"), \
                    patch.object(inst, "download_and_verify", side_effect=lambda *a, **k: dl_calls.append(1)):
                with self.assertRaisesRegex(inst.Refused, "expired"):
                    inst.run_upgrade(parsed_exp, lambda _m: None, now_nanos=future_nanos)
            self.assertEqual(dl_calls, [])


class UninstallTest(unittest.TestCase):
    def _seed_install_layout(self, work):
        state_dir = os.path.join(work, "var", "lib", "adsos4", "agent")
        bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
        unit_path = os.path.join(work, "etc", "systemd", "system", "adsos4-agent.service")
        trust_path = os.path.join(work, "etc", "adsos4", "agent", "release-trust.json")
        retain_root = os.path.join(work, "var", "lib", "adsos4", "retained")
        retained_file = os.path.join(retain_root, "op_LEAVE01", "k3s-storage", "data.db")
        for p in (state_dir, os.path.dirname(bin_path), os.path.dirname(unit_path),
                  os.path.dirname(trust_path), os.path.dirname(retained_file)):
            os.makedirs(p, exist_ok=True)
        with open(os.path.join(state_dir, "registration.json"), "w") as handle:
            handle.write('{"state":"registered"}\n')
        with open(bin_path, "wb") as handle:
            handle.write(BINARY)
        with open(unit_path, "w") as handle:
            handle.write("[Service]\nExecStart=%s run --state-dir %s\n" % (bin_path, state_dir))
        with open(trust_path, "w") as handle:
            handle.write('{"format":"adsos4.release-trust.v1"}\n')
        with open(retained_file, "wb") as handle:
            handle.write(b"retained-db-bytes")
        return state_dir, bin_path, unit_path, trust_path, retain_root, retained_file

    def test_uninstall_dry_run_emits_plan_without_mutating_host(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-uninst-dry-") as work:
            state_dir, bin_path, unit_path, trust_path, retain_root, retained_file = self._seed_install_layout(work)
            parsed = inst.build_parser().parse_args([
                "uninstall", "--dry-run",
                "--state-dir", state_dir,
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            runner = FakeRunner(script=[])
            buf = StringIO()
            with redirect_stdout(buf):
                report = inst.run_uninstall(parsed, lambda _m: None, runner=runner)
            self.assertTrue(report["dry_run"])
            self.assertFalse(report["uninstalled"])
            self.assertTrue(report["retain_root_preserved"])
            self.assertEqual(runner.executed, [])
            self.assertTrue(os.path.exists(bin_path))
            self.assertTrue(os.path.exists(unit_path))
            self.assertTrue(os.path.exists(trust_path))
            self.assertTrue(os.path.exists(state_dir))
            self.assertTrue(os.path.exists(retained_file))
            plan_steps = [a["step"] for a in report["planned_actions"]]
            self.assertIn("agent_uninstall", plan_steps)
            self.assertIn("systemctl_disable", plan_steps)
            self.assertIn("remove_unit", plan_steps)
            self.assertIn("remove_binary", plan_steps)
            self.assertIn("remove_release_trust", plan_steps)
            self.assertNotIn("purge_state", plan_steps)
            parsed_out = json.loads(buf.getvalue())
            self.assertEqual(parsed_out["command"], "uninstall")

    def test_uninstall_default_invokes_agent_and_preserves_state_and_retain_root(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-uninst-ok-") as work:
            state_dir, bin_path, unit_path, trust_path, retain_root, retained_file = self._seed_install_layout(work)
            parsed = inst.build_parser().parse_args([
                "uninstall",
                "--state-dir", state_dir,
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            runner = FakeRunner(script=[(0, '{"operation_id":"op_LEAVE01"}'), (0, ""), (0, "")])
            with patch.object(inst, "_require_root"):
                buf = StringIO()
                with redirect_stdout(buf):
                    report = inst.run_uninstall(parsed, lambda _m: None, runner=runner)
            self.assertTrue(report["uninstalled"])
            self.assertTrue(report["retain_root_preserved"])
            self.assertEqual(runner.executed[0], [bin_path, "uninstall", "--state-dir", state_dir])
            self.assertEqual(runner.executed[1], ["systemctl", "disable", "--now", inst.SERVICE_NAME])
            self.assertEqual(runner.executed[2], ["systemctl", "daemon-reload"])
            self.assertFalse(os.path.lexists(bin_path))
            self.assertFalse(os.path.lexists(unit_path))
            self.assertFalse(os.path.lexists(trust_path))
            self.assertTrue(os.path.isdir(state_dir))
            with open(retained_file, "rb") as handle:
                self.assertEqual(handle.read(), b"retained-db-bytes")

    def test_uninstall_refuses_when_agent_leave_unconfirmed_unless_forced(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-uninst-leave-") as work:
            state_dir, bin_path, unit_path, trust_path, retain_root, retained_file = self._seed_install_layout(work)
            parsed = inst.build_parser().parse_args([
                "uninstall",
                "--state-dir", state_dir,
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            runner = FakeRunner(script=[(2, "uninstall refused: remove this node in the website first")])
            with patch.object(inst, "_require_root"):
                with self.assertRaisesRegex(inst.Refused, "agent uninstall refused"):
                    inst.run_uninstall(parsed, lambda _m: None, runner=runner)
            # Nothing deleted when agent uninstall refuses.
            self.assertTrue(os.path.exists(bin_path))
            self.assertTrue(os.path.exists(unit_path))
            self.assertTrue(os.path.exists(trust_path))
            self.assertTrue(os.path.exists(retained_file))

            # With --force + --purge-state, skips agent uninstall and removes state_dir while preserving retain_root.
            forced = inst.build_parser().parse_args([
                "uninstall", "--force", "--purge-state",
                "--state-dir", state_dir,
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            forced_runner = FakeRunner(script=[(0, ""), (0, "")])
            with patch.object(inst, "_require_root"):
                buf = StringIO()
                with redirect_stdout(buf):
                    report = inst.run_uninstall(forced, lambda _m: None, runner=forced_runner)
            self.assertTrue(report["uninstalled"])
            self.assertTrue(report["steps"]["agent_uninstall"]["skipped"])
            self.assertTrue(report["steps"]["purge_state"]["removed"])
            self.assertFalse(os.path.lexists(state_dir))
            self.assertFalse(os.path.lexists(bin_path))
            self.assertFalse(os.path.lexists(unit_path))
            self.assertFalse(os.path.lexists(trust_path))
            with open(retained_file, "rb") as handle:
                self.assertEqual(handle.read(), b"retained-db-bytes")

    def test_uninstall_refuses_purge_state_overlapping_retain_root(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-uninst-overlap-") as work:
            state_dir = os.path.join(work, "var", "lib", "adsos4")
            retain_root = os.path.join(state_dir, "retained")
            os.makedirs(retain_root, exist_ok=True)
            parsed = inst.build_parser().parse_args([
                "uninstall", "--force", "--purge-state",
                "--state-dir", state_dir,
                "--binary-path", os.path.join(work, "usr", "local", "bin", "adsos4-agent"),
                "--unit-path", os.path.join(work, "etc", "systemd", "system", "adsos4-agent.service"),
                "--release-trust-file", os.path.join(work, "etc", "adsos4", "release-trust.json"),
                "--retain-root", retain_root,
            ])
            with patch.object(inst, "_require_root"):
                with self.assertRaisesRegex(inst.Refused, "retain-root"):
                    inst.run_uninstall(parsed, lambda _m: None)
            self.assertTrue(os.path.isdir(retain_root))

    def test_uninstall_refuses_purge_state_via_symlink_to_retain_root_and_unlinks_distinct_symlink(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-uninst-symlink-") as work:
            retain_root = os.path.join(work, "var", "lib", "adsos4", "retained")
            retained_sub = os.path.join(retain_root, "sub")
            retained_file = os.path.join(retained_sub, "keep.db")
            os.makedirs(retained_sub, exist_ok=True)
            with open(retained_file, "wb") as handle:
                handle.write(b"important-retained-state")

            sym_to_retain = os.path.join(work, "sym-retain")
            os.symlink(retain_root, sym_to_retain)

            # 1. --state-dir <symlink_to_retain_root>/sub --purge-state --force must be refused without deleting retained files.
            bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
            unit_path = os.path.join(work, "etc", "systemd", "system", "adsos4-agent.service")
            trust_path = os.path.join(work, "etc", "adsos4", "release-trust.json")
            for p in (bin_path, unit_path, trust_path):
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as handle:
                    handle.write(b"x")

            parsed_sub = inst.build_parser().parse_args([
                "uninstall", "--force", "--purge-state",
                "--state-dir", os.path.join(sym_to_retain, "sub"),
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            runner_sub = FakeRunner(script=[])
            with patch.object(inst, "_require_root"):
                with self.assertRaisesRegex(inst.Refused, "retain-root"):
                    inst.run_uninstall(parsed_sub, lambda _m: None, runner=runner_sub)
            self.assertEqual(runner_sub.executed, [])
            with open(retained_file, "rb") as handle:
                self.assertEqual(handle.read(), b"important-retained-state")
            self.assertTrue(os.path.exists(bin_path))

            # 2. --state-dir <symlink_to_retain_root> --purge-state --force must also be refused.
            parsed_direct = inst.build_parser().parse_args([
                "uninstall", "--force", "--purge-state",
                "--state-dir", sym_to_retain,
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            with patch.object(inst, "_require_root"):
                with self.assertRaisesRegex(inst.Refused, "retain-root"):
                    inst.run_uninstall(parsed_direct, lambda _m: None, runner=runner_sub)
            self.assertTrue(os.path.islink(sym_to_retain))
            with open(retained_file, "rb") as handle:
                self.assertEqual(handle.read(), b"important-retained-state")

            # 3. Distinct symlinked --state-dir only unlinks the symlink leaf, leaving target dir and retain_root intact.
            distinct_target = os.path.join(work, "distinct-target")
            os.makedirs(distinct_target, exist_ok=True)
            distinct_file = os.path.join(distinct_target, "keep.txt")
            with open(distinct_file, "wb") as handle:
                handle.write(b"distinct-target-bytes")
            sym_distinct = os.path.join(work, "var", "lib", "adsos4", "agent-link")
            os.symlink(distinct_target, sym_distinct)

            parsed_distinct = inst.build_parser().parse_args([
                "uninstall", "--force", "--purge-state",
                "--state-dir", sym_distinct,
                "--binary-path", bin_path,
                "--unit-path", unit_path,
                "--release-trust-file", trust_path,
                "--retain-root", retain_root,
            ])
            runner_distinct = FakeRunner(script=[(0, ""), (0, "")])
            with patch.object(inst, "_require_root"):
                buf = StringIO()
                with redirect_stdout(buf):
                    report = inst.run_uninstall(parsed_distinct, lambda _m: None, runner=runner_distinct)
            self.assertTrue(report["uninstalled"])
            self.assertTrue(report["steps"]["purge_state"]["removed"])
            self.assertFalse(os.path.lexists(sym_distinct))
            with open(distinct_file, "rb") as handle:
                self.assertEqual(handle.read(), b"distinct-target-bytes")
            with open(retained_file, "rb") as handle:
                self.assertEqual(handle.read(), b"important-retained-state")


class SiteR2OffloadTest(unittest.TestCase):
    """Tests for --layout site-r2 + --installer-ticket single-hop R2 offload."""

    @staticmethod
    def _make_ca_and_server_cert(work, prefix, ip="127.0.0.1"):
        ca_key = os.path.join(work, prefix + "-ca.key")
        ca_pem = os.path.join(work, prefix + "-ca.pem")
        srv_key = os.path.join(work, prefix + "-srv.key")
        srv_csr = os.path.join(work, prefix + "-srv.csr")
        srv_pem = os.path.join(work, prefix + "-srv.pem")
        ext = os.path.join(work, prefix + "-ext.cnf")
        run = lambda *args: subprocess.run(args, check=True, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, cwd=work)
        run("openssl", "req", "-x509", "-new", "-newkey", "ed25519", "-keyout", ca_key,
            "-out", ca_pem, "-days", "2", "-nodes", "-subj", "/CN=" + prefix + "-ca")
        run("openssl", "req", "-new", "-newkey", "ed25519", "-keyout", srv_key, "-out", srv_csr,
            "-nodes", "-subj", "/CN=" + ip)
        with open(ext, "w", encoding="utf-8") as handle:
            handle.write("subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n"
                         "keyUsage=digitalSignature,keyEncipherment\n" % ip)
        run("openssl", "x509", "-req", "-in", srv_csr, "-CA", ca_pem, "-CAkey", ca_key,
            "-CAcreateserial", "-out", srv_pem, "-days", "2", "-extfile", ext)
        return ca_pem, srv_pem, srv_key

    def test_site_r2_relative_url_mapping_and_ticket_requirement(self):
        # Missing ticket must be refused for site-r2.
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop(inst.ENV_INSTALLER_TICKET, None)
            with self.assertRaisesRegex(inst.Refused, "installer-ticket"):
                inst.Downloader("https://site.example.net", "site-r2")

        # Ticket from env works and maps all 3 files cleanly.
        with patch.dict(os.environ, {inst.ENV_INSTALLER_TICKET: "tkt-wave19-env"}, clear=False):
            dl = inst.Downloader("https://site.example.net", "site-r2")
            self.assertEqual(dl.installer_ticket, "tkt-wave19-env")
            self.assertEqual(dl.relative_url(inst.POLICY_NAME), "/api/v1/installer/ticket-artifact/policy")
            self.assertEqual(dl.relative_url("candidate/" + inst.ENVELOPE_NAME),
                             "/api/v1/installer/ticket-artifact/envelope")
            self.assertEqual(dl.relative_url("candidate/bin/" + inst.AGENT_BINARY_NAME),
                             "/api/v1/installer/ticket-artifact/binary")

        # Existing github layout remains unchanged.
        gh = inst.Downloader("https://github.com/greenpng/adsos4/releases/download/v4.0.0/", "github")
        self.assertEqual(gh.relative_url(inst.POLICY_NAME),
                         "/greenpng/adsos4/releases/download/v4.0.0/policy.json")
        self.assertEqual(gh.relative_url("candidate/bin/adsos4-agent"),
                         "/greenpng/adsos4/releases/download/v4.0.0/bin__adsos4-agent")

        # CLI parser accepts --layout site-r2, --installer-ticket, and --r2-ca-file.
        parsed = inst.build_parser().parse_args([
            "verify-candidate",
            "--policy", "/tmp/policy.json",
            "--distribution-url", "https://site.example.net",
            "--layout", "site-r2",
            "--installer-ticket", "tkt-wave19-cli",
            "--r2-ca-file", "/tmp/r2.pem",
            "--download-dir", "/tmp/dl",
        ])
        self.assertEqual(parsed.layout, "site-r2")
        self.assertEqual(parsed.installer_ticket, "tkt-wave19-cli")
        self.assertEqual(parsed.r2_ca_file, "/tmp/r2.pem")

    def test_site_r2_real_tls13_redirect_with_pinned_r2_ca_and_no_ticket_leak(self):
        import http.server
        import ssl
        import threading

        with tempfile.TemporaryDirectory(prefix="adsos4-site-r2-") as work:
            site_ca, site_srv_pem, site_srv_key = self._make_ca_and_server_cert(work, "site")
            r2_ca, r2_srv_pem, r2_srv_key = self._make_ca_and_server_cert(work, "r2")

            key, spki, keyid = openssl_keypair(work)
            payload, digest = canonical_manifest_text()
            policy_obj = operator_policy(expected_digest=digest, public_keys_spki_base64=[spki])
            body_policy = json.dumps(policy_obj).encode()
            body_envelope = envelope_text(payload, key, keyid).encode()
            policy = inst._strict_json(body_policy, "policy", inst.MAX_POLICY_BYTES, inst.POLICY_KEYS)

            r2_files = {
                "/r2/policy": body_policy,
                "/r2/envelope": body_envelope,
                "/r2/binary": BINARY,
            }
            r2_seen = []
            site_seen = []

            class R2Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    r2_seen.append({
                        "path": self.path,
                        "ticket": self.headers.get("X-Adsos-Installer-Ticket"),
                        "auth": self.headers.get("Authorization"),
                        "cluster": self.headers.get("X-Adsos-Cluster-ID"),
                        "channel": self.headers.get("X-Adsos-Channel"),
                    })
                    body = r2_files.get(self.path.split("?", 1)[0])
                    if body is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            r2_server = http.server.HTTPServer(("127.0.0.1", 0), R2Handler)
            r2_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            r2_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            r2_ctx.load_cert_chain(r2_srv_pem, r2_srv_key)
            r2_server.socket = r2_ctx.wrap_socket(r2_server.socket, server_side=True)
            r2_thread = threading.Thread(target=r2_server.serve_forever, daemon=True)
            r2_thread.start()
            r2_base = "https://127.0.0.1:%d" % r2_server.server_address[1]

            class SiteHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    site_seen.append({
                        "path": self.path,
                        "ticket": self.headers.get("X-Adsos-Installer-Ticket"),
                    })
                    if self.headers.get("X-Adsos-Installer-Ticket") != "tkt-wave19-valid":
                        self.send_response(403)
                        self.end_headers()
                        return
                    mapping = {
                        "/api/v1/installer/ticket-artifact/policy": (307, "/r2/policy?v=1", True),
                        "/api/v1/installer/ticket-artifact/envelope": (302, "/r2/envelope?v=1", False),
                        "/api/v1/installer/ticket-artifact/binary": (307, "/r2/binary?v=1", True),
                    }
                    entry = mapping.get(self.path)
                    if entry is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    status, target, use_download_prefix = entry
                    self.send_response(status)
                    self.send_header("Location", r2_base + target)
                    self.send_header("X-Adsos-Download-Authorization", "Scoped wave19-dl")
                    if use_download_prefix:
                        self.send_header("X-Adsos-Download-Cluster-ID", "cl_wave19")
                        self.send_header("X-Adsos-Download-Channel", "installer")
                    else:
                        self.send_header("X-Adsos-Cluster-ID", "cl_wave19")
                        self.send_header("X-Adsos-Channel", "installer")
                    self.send_header("Content-Length", "0")
                    self.end_headers()

                def log_message(self, *args):
                    pass

            site_server = http.server.HTTPServer(("127.0.0.1", 0), SiteHandler)
            site_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            site_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            site_ctx.load_cert_chain(site_srv_pem, site_srv_key)
            site_server.socket = site_ctx.wrap_socket(site_server.socket, server_side=True)
            site_thread = threading.Thread(target=site_server.serve_forever, daemon=True)
            site_thread.start()
            site_url = "https://127.0.0.1:%d" % site_server.server_address[1]

            try:
                staged = inst.download_and_verify(
                    policy, site_url, "site-r2", site_ca,
                    os.path.join(work, "staging-root"), NOW, lambda _m: None,
                    installer_ticket="tkt-wave19-valid", r2_ca_file=r2_ca,
                )
                try:
                    self.assertTrue(staged["result"]["integrity_verified"])
                    self.assertEqual(staged["result"]["signers"], [keyid])
                    with open(staged["binary_path"], "rb") as handle:
                        self.assertEqual(handle.read(), BINARY)
                finally:
                    shutil.rmtree(staged["staging"])

                # Verify site-user received ticket on all 3 paths.
                self.assertEqual([s["path"] for s in site_seen], [
                    "/api/v1/installer/ticket-artifact/policy",
                    "/api/v1/installer/ticket-artifact/envelope",
                    "/api/v1/installer/ticket-artifact/binary",
                ])
                for s in site_seen:
                    self.assertEqual(s["ticket"], "tkt-wave19-valid")

                # Verify R2 NEVER received X-Adsos-Installer-Ticket and DID receive scoped headers.
                self.assertEqual(len(r2_seen), 3)
                for r in r2_seen:
                    self.assertIsNone(r["ticket"])
                    self.assertEqual(r["auth"], "Scoped wave19-dl")
                    self.assertEqual(r["cluster"], "cl_wave19")
                    self.assertEqual(r["channel"], "installer")

                # Wrong pinned R2 CA must fail closed.
                with self.assertRaises(inst.Refused):
                    inst.download_and_verify(
                        policy, site_url, "site-r2", site_ca,
                        os.path.join(work, "staging-wrong-ca"), NOW, lambda _m: None,
                        installer_ticket="tkt-wave19-valid", r2_ca_file=site_ca,
                    )
            finally:
                site_server.shutdown()
                site_server.server_close()
                site_thread.join(timeout=5)
                r2_server.shutdown()
                r2_server.server_close()
                r2_thread.join(timeout=5)

    def test_site_r2_rejects_402_chained_ssrf_and_tampered_without_retrying(self):
        class FakeResp:
            def __init__(self, status, headers=None, body=b""):
                self.status = status
                self._headers = {k.lower(): v for k, v in (headers or {}).items()}
                self._body = body
                self._pos = 0

            def getheader(self, name, default=None):
                return self._headers.get(name.lower(), default)

            def read(self, amt=-1):
                if amt is None or amt < 0:
                    chunk = self._body[self._pos:]
                    self._pos = len(self._body)
                    return chunk
                chunk = self._body[self._pos:self._pos + amt]
                self._pos += len(chunk)
                return chunk

        def make_factory(responses_by_host, calls):
            class FakeConn:
                def __init__(self, host, port, context, timeout):
                    self.host = host
                    self.port = port
                    self.resp = None

                def request(self, method, path, headers=None):
                    calls.append((self.host, method, path, dict(headers or {})))
                    self.resp = responses_by_host[self.host].pop(0)

                def getresponse(self):
                    return self.resp

                def close(self):
                    pass

            return FakeConn

        # 1. HTTP 402 from site-user -> Refused immediately with 0 retries.
        calls_402 = []
        sleeps = []
        dl = inst.Downloader(
            "https://site.example.net", "site-r2",
            attempts=3, sleeper=sleeps.append,
            connection_factory=make_factory({
                "site.example.net": [FakeResp(402, body=b'{"code":"download_quota_exceeded"}')],
            }, calls_402),
            installer_ticket="tkt-wave19-402",
        )
        with self.assertRaisesRegex(inst.Refused, "download_quota_exceeded"):
            dl.fetch(inst.POLICY_NAME, None, inst.MAX_POLICY_BYTES)
        self.assertEqual(len(calls_402), 1)
        self.assertEqual(sleeps, [])

        # 2. HTTP 402 from R2 redirect target -> Refused immediately with 0 retries.
        calls_r2_402 = []
        dl_r2_402 = inst.Downloader(
            "https://site.example.net", "site-r2",
            attempts=3, sleeper=sleeps.append,
            connection_factory=make_factory({
                "site.example.net": [FakeResp(307, headers={"Location": "https://r2.example.net/obj"})],
                "r2.example.net": [FakeResp(402, body=b'{"code":"download_quota_exceeded"}')],
            }, calls_r2_402),
            installer_ticket="tkt-wave19-402",
        )
        with self.assertRaisesRegex(inst.Refused, "download_quota_exceeded"):
            dl_r2_402.fetch(inst.POLICY_NAME, None, inst.MAX_POLICY_BYTES)
        self.assertEqual(len(calls_r2_402), 2)
        self.assertEqual(sleeps, [])
        self.assertNotIn("X-Adsos-Installer-Ticket", calls_r2_402[1][3])

        # 3. Chained redirect 307 -> 307 refused without contacting hop 2.
        calls_chain = []
        dl_chain = inst.Downloader(
            "https://site.example.net", "site-r2",
            attempts=1,
            connection_factory=make_factory({
                "site.example.net": [FakeResp(307, headers={"Location": "https://r2.example.net/hop1"})],
                "r2.example.net": [FakeResp(307, headers={"Location": "https://evil.example.net/hop2"})],
                "evil.example.net": [FakeResp(200, headers={"Content-Length": "4"}, body=b"evil")],
            }, calls_chain),
            installer_ticket="tkt-wave19-chain",
        )
        with self.assertRaisesRegex(inst.Refused, "chained redirect"):
            dl_chain.fetch(inst.POLICY_NAME, None, inst.MAX_POLICY_BYTES)
        self.assertEqual([c[0] for c in calls_chain], ["site.example.net", "r2.example.net"])

        # 4. Non-HTTPS and private/link-local SSRF redirects refused from public site-user.
        for bad_loc in (
            "http://r2.example.net/obj",
            "https://127.0.0.1:8443/obj",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.5/obj",
            "https://localhost/obj",
        ):
            calls_ssrf = []
            dl_ssrf = inst.Downloader(
                "https://site.example.net", "site-r2",
                attempts=1,
                connection_factory=make_factory({
                    "site.example.net": [FakeResp(307, headers={"Location": bad_loc})],
                }, calls_ssrf),
                installer_ticket="tkt-wave19-ssrf",
            )
            with self.assertRaises(inst.Refused):
                dl_ssrf.fetch(inst.POLICY_NAME, None, inst.MAX_POLICY_BYTES)
            self.assertEqual(len(calls_ssrf), 1)

        # 5. Tampered bytes from R2 refused on SHA-256 mismatch without retrying.
        calls_tamper = []
        want_sha = "sha256:" + hashlib.sha256(b"expected-bytes").hexdigest()
        dl_tamper = inst.Downloader(
            "https://site.example.net", "site-r2",
            attempts=3, sleeper=sleeps.append,
            connection_factory=make_factory({
                "site.example.net": [FakeResp(307, headers={"Location": "https://r2.example.net/bin"})],
                "r2.example.net": [FakeResp(200, headers={"Content-Length": "14"}, body=b"tampered-bytes")],
            }, calls_tamper),
            installer_ticket="tkt-wave19-tamper",
        )
        with self.assertRaisesRegex(inst.Refused, "digest"):
            dl_tamper.fetch("candidate/bin/adsos4-agent", None, 1024, expected_size=14, expected_sha=want_sha)
        self.assertEqual(len(calls_tamper), 2)
        self.assertEqual(sleeps, [])

    def test_site_r2_direct_policy_zero_debits_and_307_single_use_envelope_binary(self):
        import http.server
        import ssl
        import threading

        with tempfile.TemporaryDirectory(prefix="adsos4-site-r2-direct-") as work:
            site_ca, site_srv_pem, site_srv_key = self._make_ca_and_server_cert(work, "site-dir")
            r2_ca, r2_srv_pem, r2_srv_key = self._make_ca_and_server_cert(work, "r2-dir")

            key, spki, keyid = openssl_keypair(work)
            payload, digest = canonical_manifest_text()
            policy_obj = operator_policy(expected_digest=digest, public_keys_spki_base64=[spki])
            body_policy = json.dumps(policy_obj).encode()
            body_envelope = envelope_text(payload, key, keyid).encode()
            policy = inst._strict_json(body_policy, "policy", inst.MAX_POLICY_BYTES, inst.POLICY_KEYS)

            r2_single_use = {
                "/r2/single/envelope": body_envelope,
                "/r2/single/binary": BINARY,
            }
            r2_consumed = set()
            r2_hits = []
            debits = {"count": 0}

            class SingleUseR2Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    path = self.path.split("?", 1)[0]
                    r2_hits.append({
                        "path": path,
                        "ticket": self.headers.get("X-Adsos-Installer-Ticket"),
                        "auth": self.headers.get("Authorization"),
                    })
                    if path in r2_consumed:
                        self.send_response(410)
                        self.end_headers()
                        return
                    body = r2_single_use.get(path)
                    if body is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    r2_consumed.add(path)
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            r2_server = http.server.HTTPServer(("127.0.0.1", 0), SingleUseR2Handler)
            r2_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            r2_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            r2_ctx.load_cert_chain(r2_srv_pem, r2_srv_key)
            r2_server.socket = r2_ctx.wrap_socket(r2_server.socket, server_side=True)
            r2_thread = threading.Thread(target=r2_server.serve_forever, daemon=True)
            r2_thread.start()
            r2_base = "https://127.0.0.1:%d" % r2_server.server_address[1]

            class DirectPolicySiteHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.headers.get("X-Adsos-Installer-Ticket") != "tkt-direct-policy":
                        self.send_response(403)
                        self.end_headers()
                        return
                    if self.path == "/api/v1/installer/ticket-artifact/policy":
                        # Served directly from site-user with HTTP 200 and 0 R2 debits.
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body_policy)))
                        self.end_headers()
                        self.wfile.write(body_policy)
                        return
                    if self.path == "/api/v1/installer/ticket-artifact/envelope":
                        debits["count"] += 1
                        self.send_response(307)
                        self.send_header("Location", r2_base + "/r2/single/envelope?use=once")
                        self.send_header("X-Adsos-Download-Authorization", "Scoped env-once")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if self.path == "/api/v1/installer/ticket-artifact/binary":
                        debits["count"] += 1
                        self.send_response(307)
                        self.send_header("Location", r2_base + "/r2/single/binary?use=once")
                        self.send_header("X-Adsos-Download-Authorization", "Scoped bin-once")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(404)
                    self.end_headers()

                def log_message(self, *args):
                    pass

            site_server = http.server.HTTPServer(("127.0.0.1", 0), DirectPolicySiteHandler)
            site_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            site_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            site_ctx.load_cert_chain(site_srv_pem, site_srv_key)
            site_server.socket = site_ctx.wrap_socket(site_server.socket, server_side=True)
            site_thread = threading.Thread(target=site_server.serve_forever, daemon=True)
            site_thread.start()
            site_url = "https://127.0.0.1:%d" % site_server.server_address[1]

            try:
                staged = inst.download_and_verify(
                    policy, site_url, "site-r2", site_ca,
                    os.path.join(work, "staging-root"), NOW, lambda _m: None,
                    installer_ticket="tkt-direct-policy", r2_ca_file=r2_ca,
                )
                try:
                    self.assertTrue(staged["result"]["integrity_verified"])
                    self.assertEqual(staged["result"]["signers"], [keyid])
                finally:
                    shutil.rmtree(staged["staging"])
                # Policy served directly (0 debits); only envelope + binary hit R2 (2 debits).
                self.assertEqual(debits["count"], 2)
                self.assertEqual([h["path"] for h in r2_hits], ["/r2/single/envelope", "/r2/single/binary"])
                for h in r2_hits:
                    self.assertIsNone(h["ticket"])
            finally:
                site_server.shutdown()
                site_server.server_close()
                site_thread.join(timeout=5)
                r2_server.shutdown()
                r2_server.server_close()
                r2_thread.join(timeout=5)

    def test_site_r2_clean_cold_start_reads_ticket_file_and_reuses_verified_cache(self):
        import http.server
        import ssl
        import threading

        with tempfile.TemporaryDirectory(prefix="adsos4-dt09-cold-") as work:
            site_ca, site_srv_pem, site_srv_key = self._make_ca_and_server_cert(work, "site-cold")
            r2_ca, r2_srv_pem, r2_srv_key = self._make_ca_and_server_cert(work, "r2-cold")

            key, spki, keyid = openssl_keypair(work)
            payload, digest = canonical_manifest_text()
            policy_obj = operator_policy(expected_digest=digest, public_keys_spki_base64=[spki])
            body_policy = json.dumps(policy_obj).encode()
            body_envelope = envelope_text(payload, key, keyid).encode()
            policy = inst._strict_json(body_policy, "policy", inst.MAX_POLICY_BYTES, inst.POLICY_KEYS)

            ticket_path = os.path.join(work, "adsos4-ticket.txt")
            with open(ticket_path, "w", encoding="utf-8") as fh:
                fh.write("tkt-dt09-from-file\n")
            os.chmod(ticket_path, 0o644)

            # World-readable ticket file must be refused when resolving installer ticket.
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop(inst.ENV_INSTALLER_TICKET, None)
                with self.assertRaisesRegex(inst.Refused, "ticket-file|mode|0600"):
                    inst.resolve_installer_ticket("", ticket_path)

            os.chmod(ticket_path, 0o600)
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop(inst.ENV_INSTALLER_TICKET, None)
                self.assertEqual(inst.resolve_installer_ticket("", ticket_path), "tkt-dt09-from-file")

            r2_hits = []
            r2_bodies = {
                "/r2/cold/envelope": body_envelope,
                "/r2/cold/binary": BINARY,
            }

            class ColdR2Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    path = self.path.split("?", 1)[0]
                    r2_hits.append(path)
                    body = r2_bodies.get(path)
                    if body is None:
                        self.send_response(404)
                        self.end_headers()
                        return
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def log_message(self, *args):
                    pass

            r2_server = http.server.HTTPServer(("127.0.0.1", 0), ColdR2Handler)
            r2_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            r2_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            r2_ctx.load_cert_chain(r2_srv_pem, r2_srv_key)
            r2_server.socket = r2_ctx.wrap_socket(r2_server.socket, server_side=True)
            r2_thread = threading.Thread(target=r2_server.serve_forever, daemon=True)
            r2_thread.start()
            r2_base = "https://127.0.0.1:%d" % r2_server.server_address[1]

            class ColdSiteHandler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    if self.headers.get("X-Adsos-Installer-Ticket") != "tkt-dt09-from-file":
                        self.send_response(403)
                        self.end_headers()
                        return
                    if self.path == "/api/v1/installer/ticket-artifact/policy":
                        self.send_response(200)
                        self.send_header("Content-Length", str(len(body_policy)))
                        self.end_headers()
                        self.wfile.write(body_policy)
                        return
                    if self.path == "/api/v1/installer/ticket-artifact/envelope":
                        self.send_response(307)
                        self.send_header("Location", r2_base + "/r2/cold/envelope")
                        self.send_header("X-Adsos-Download-Authorization", "AdsOS4-Scoped-Download cold-env")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    if self.path == "/api/v1/installer/ticket-artifact/binary":
                        self.send_response(307)
                        self.send_header("Location", r2_base + "/r2/cold/binary")
                        self.send_header("X-Adsos-Download-Authorization", "AdsOS4-Scoped-Download cold-bin")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    self.send_response(404)
                    self.end_headers()

                def log_message(self, *args):
                    pass

            site_server = http.server.HTTPServer(("127.0.0.1", 0), ColdSiteHandler)
            site_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            site_ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            site_ctx.load_cert_chain(site_srv_pem, site_srv_key)
            site_server.socket = site_ctx.wrap_socket(site_server.socket, server_side=True)
            site_thread = threading.Thread(target=site_server.serve_forever, daemon=True)
            site_thread.start()
            site_url = "https://127.0.0.1:%d" % site_server.server_address[1]

            dl_root = os.path.join(work, "dl-root")
            try:
                with patch.dict(os.environ, {}, clear=False):
                    os.environ.pop(inst.ENV_INSTALLER_TICKET, None)
                    # 1. Clean cold start with ONLY --ticket-file (zero env var, zero --installer-ticket).
                    staged1 = inst.download_and_verify(
                        policy, site_url, "site-r2", site_ca,
                        dl_root, NOW, lambda _m: None,
                        r2_ca_file=r2_ca, ticket_file=ticket_path,
                    )
                    try:
                        self.assertTrue(staged1["result"]["integrity_verified"])
                    finally:
                        shutil.rmtree(staged1["staging"])
                    self.assertEqual(r2_hits, ["/r2/cold/envelope", "/r2/cold/binary"])

                    # 2. Re-running against same download_root reuses locally verified envelope + binary -> 0 extra R2 reads!
                    staged2 = inst.download_and_verify(
                        policy, site_url, "site-r2", site_ca,
                        dl_root, NOW, lambda _m: None,
                        r2_ca_file=r2_ca, ticket_file=ticket_path,
                    )
                    try:
                        self.assertTrue(staged2["result"]["integrity_verified"])
                        with open(staged2["binary_path"], "rb") as fh:
                            self.assertEqual(fh.read(), BINARY)
                    finally:
                        shutil.rmtree(staged2["staging"])
                    self.assertEqual(len(r2_hits), 2, "verified local cache must avoid duplicate R2 reads")

                    # 3. Tampering cached binary must be rejected and re-fetched from R2 (envelope still reused!).
                    bin_hex = hashlib.sha256(BINARY).hexdigest()
                    cached_bin = os.path.join(dl_root, "verified-cache", "bin-" + bin_hex)
                    with open(cached_bin, "r+b") as fh:
                        b0 = fh.read(1)
                        fh.seek(0)
                        fh.write(bytes([b0[0] ^ 0xFF]))
                    staged3 = inst.download_and_verify(
                        policy, site_url, "site-r2", site_ca,
                        dl_root, NOW, lambda _m: None,
                        r2_ca_file=r2_ca, ticket_file=ticket_path,
                    )
                    try:
                        self.assertTrue(staged3["result"]["integrity_verified"])
                        with open(staged3["binary_path"], "rb") as fh:
                            self.assertEqual(fh.read(), BINARY)
                    finally:
                        shutil.rmtree(staged3["staging"])
                    self.assertEqual(r2_hits, ["/r2/cold/envelope", "/r2/cold/binary", "/r2/cold/binary"])
            finally:
                site_server.shutdown()
                site_server.server_close()
                site_thread.join(timeout=5)
                r2_server.shutdown()
                r2_server.server_close()
                r2_thread.join(timeout=5)


@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
class AccountPoolInstallTest(unittest.TestCase):
    def test_account_pool_install_chain_writes_pool_metadata_and_starts_standby(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-pool-inst-") as work:
            state_dir = os.path.join(work, "state")
            os.mkdir(state_dir, 0o700)
            pool_id = "aps_01POOLINSTALLTEST01"
            account_id = "acc_01POOLACCOUNT01"
            enroll_json = json.dumps({
                "registration_state": "registered",
                "fingerprint": "sha256:" + "a" * 64,
                "registration_snapshot": {
                    "node_id": pool_id,
                    "cluster_id": "",
                    "pool_mode": "account_pool",
                    "account_id": account_id,
                    "status": "unassigned",
                    "display_name": "pool-srv-01",
                },
            })
            bootstrap_json = json.dumps({
                "registration_state": "registered",
                "node_id": pool_id,
                "certificate_saved": True,
                "material_version": 0,
                "material_unavailable": False,
                "node_api_saved": True,
                "action_keys_saved": True,
                "pool_mode": "account_pool",
                "account_id": account_id,
            })
            install_json = '{"service":"adsos4-agent.service","node_wire":true,"installed":true,"started":false}'
            status_json = json.dumps({
                "registration_state": "registered",
                "fingerprint": "sha256:" + "a" * 64,
                "registration_snapshot": {
                    "node_id": pool_id,
                    "cluster_id": "",
                    "pool_mode": "account_pool",
                    "account_id": account_id,
                    "status": "unassigned",
                },
                "control_connection": "configured_unverified",
            })
            runner = FakeRunner([
                (0, enroll_json),
                (0, bootstrap_json),
                (0, install_json),
                (0, ""),
                (0, "active"),
                (0, status_json),
            ])
            opts = {
                "state_dir": state_dir,
                "binary_path": "/usr/local/bin/adsos4-agent",
                "site": "https://website.example",
                "ticket_file": "/private/ticket",
                "site_ca_file": "/private/site-ca.pem",
                "node_api_origin": "https://node.example:9443",
                "node_api_ca_file": "/private/node-ca.pem",
                "action_keys_file": "/private/action-keys.pem",
                "panel_origin": "",
                "panel_ca_file": "",
                "name": "pool-srv-01",
            }
            args = type("Args", (), {"no_start": False})()
            report = chain_report()
            inst._install_chain(opts, args, runner, report)

            self.assertTrue(report["ready"])
            self.assertTrue(report["pool_standby"])
            self.assertTrue(report["agent_started"])
            self.assertEqual(report["pool_mode"], "account_pool")
            self.assertEqual(report["account_id"], account_id)
            self.assertEqual(report["node_id"], pool_id)
            self.assertTrue(report["foundation_action_key_pinned"])
            self.assertIn("--node-wire", runner.executed[2])
            self.assertEqual(runner.executed[3], ["systemctl", "start", inst.SERVICE_NAME])

            pool_meta_path = os.path.join(state_dir, "runtime", "pool-identity.json")
            self.assertTrue(os.path.isfile(pool_meta_path))
            self.assertEqual(stat.S_IMODE(os.stat(pool_meta_path).st_mode), 0o600)
            with open(pool_meta_path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            self.assertEqual(saved["node_id"], pool_id)
            self.assertEqual(saved["pool_mode"], "account_pool")
            self.assertEqual(saved["account_id"], account_id)
            self.assertEqual(saved["status"], "unassigned")
            self.assertEqual(saved["display_name"], "pool-srv-01")

    def test_verify_enrolled_node_identity_accepts_account_pool_state(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-pool-id-") as work:
            state_dir = os.path.join(work, "state")
            os.makedirs(os.path.join(state_dir, "runtime"), mode=0o700, exist_ok=True)
            os.chmod(state_dir, 0o700)
            os.chmod(os.path.join(state_dir, "runtime"), 0o700)
            pool_id = "aps_01POOLUPGRADE00001"
            account_id = "acc_01POOLUPGRADE00001"

            key_path = os.path.join(state_dir, "identity.key")
            subprocess.run(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
                            "-out", key_path], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.chmod(key_path, 0o600)
            shutil.copyfile(key_path, os.path.join(state_dir, "runtime", "identity.key"))
            os.chmod(os.path.join(state_dir, "runtime", "identity.key"), 0o600)
            spki_der = subprocess.run(["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"],
                                      check=True, stdout=subprocess.PIPE).stdout
            fingerprint = "sha256:" + hashlib.sha256(spki_der).hexdigest()
            cert_path = os.path.join(state_dir, "runtime", "node.crt")
            csr_path = os.path.join(state_dir, "node.csr")
            subprocess.run(["openssl", "req", "-new", "-key", key_path, "-subj", "/CN=" + pool_id, "-out", csr_path],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["openssl", "x509", "-req", "-in", csr_path, "-signkey", key_path,
                            "-days", "30", "-out", cert_path],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.unlink(csr_path)
            os.chmod(cert_path, 0o600)

            reg_path = os.path.join(state_dir, "registration.json")
            with open(reg_path, "w", encoding="utf-8") as fh:
                json.dump({
                    "version": 1,
                    "site": "https://website.example",
                    "ticket_sha256": "0" * 64,
                    "display_name": "pool-upg-01",
                    "fingerprint": fingerprint,
                    "state": "registered",
                    "created_at": "2026-01-01T00:00:00Z",
                    "completed_at": "2026-01-01T00:01:00Z",
                    "registration_snapshot": {
                        "node_id": pool_id,
                        "cluster_id": "",
                        "pool_mode": "account_pool",
                        "account_id": account_id,
                        "status": "unassigned",
                        "removed": False,
                    },
                }, fh)
            os.chmod(reg_path, 0o600)

            now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
            info = inst.verify_enrolled_node_identity(state_dir, now_valid)
            self.assertEqual(info["node_id"], pool_id)
            self.assertEqual(info["cluster_id"], "")
            self.assertEqual(info["pool_mode"], "account_pool")
            self.assertEqual(info["account_id"], account_id)


@unittest.skipUnless(openssl_available(), "system OpenSSL is required")
class Wave28AgentUpgradeRollbackAndMTLSTest(unittest.TestCase):
    def _seed_enrolled_mtls_node(self, work, state_dir, node_id="nd_" + "A" * 26):
        """Create real server CA + server cert (127.0.0.1) and node client CA + enrolled node cert."""
        os.makedirs(os.path.join(state_dir, "runtime"), mode=0o700, exist_ok=True)
        os.chmod(state_dir, 0o700)
        os.chmod(os.path.join(state_dir, "runtime"), 0o700)

        # 1. Server CA + localhost/127.0.0.1 server cert
        srv_ca_key = os.path.join(work, "srv-ca.key")
        srv_ca_crt = os.path.join(work, "srv-ca.crt")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_ca_key],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "req", "-x509", "-new", "-key", srv_ca_key, "-subj", "/CN=test-node-api-ca",
                        "-days", "30", "-out", srv_ca_crt],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        srv_key = os.path.join(work, "srv.key")
        srv_csr = os.path.join(work, "srv.csr")
        srv_crt = os.path.join(work, "srv.crt")
        srv_ext = os.path.join(work, "srv.ext")
        with open(srv_ext, "w", encoding="utf-8") as fh:
            fh.write("subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", srv_key],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "req", "-new", "-key", srv_key, "-subj", "/CN=localhost", "-out", srv_csr],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "x509", "-req", "-in", srv_csr, "-CA", srv_ca_crt, "-CAkey", srv_ca_key,
                        "-CAcreateserial", "-days", "30", "-extfile", srv_ext, "-out", srv_crt],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # 2. Client CA + enrolled node client cert/key
        cli_ca_key = os.path.join(work, "cli-ca.key")
        cli_ca_crt = os.path.join(work, "cli-ca.crt")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", cli_ca_key],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "req", "-x509", "-new", "-key", cli_ca_key, "-subj", "/CN=test-node-client-ca",
                        "-days", "30", "-out", cli_ca_crt],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        key_path = os.path.join(state_dir, "identity.key")
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key_path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(key_path, 0o600)
        shutil.copyfile(key_path, os.path.join(state_dir, "runtime", "identity.key"))
        os.chmod(os.path.join(state_dir, "runtime", "identity.key"), 0o600)
        spki_der = subprocess.run(["openssl", "pkey", "-in", key_path, "-pubout", "-outform", "DER"],
                                  check=True, stdout=subprocess.PIPE).stdout
        fingerprint = "sha256:" + hashlib.sha256(spki_der).hexdigest()

        cli_csr = os.path.join(work, "cli.csr")
        cli_ext = os.path.join(work, "cli.ext")
        with open(cli_ext, "w", encoding="utf-8") as fh:
            fh.write("extendedKeyUsage=clientAuth\n")
        cert_path = os.path.join(state_dir, "runtime", "node.crt")
        subprocess.run(["openssl", "req", "-new", "-key", key_path, "-subj", "/CN=" + node_id, "-out", cli_csr],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(["openssl", "x509", "-req", "-in", cli_csr, "-CA", cli_ca_crt, "-CAkey", cli_ca_key,
                        "-CAcreateserial", "-days", "30", "-extfile", cli_ext, "-out", cert_path],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.chmod(cert_path, 0o600)

        reg_path = os.path.join(state_dir, "registration.json")
        with open(reg_path, "w", encoding="utf-8") as fh:
            json.dump({
                "version": 1,
                "site": "https://website.example",
                "ticket_sha256": "0" * 64,
                "display_name": "node-01",
                "fingerprint": fingerprint,
                "state": "registered",
                "created_at": "2026-01-01T00:00:00Z",
                "completed_at": "2026-01-01T00:01:00Z",
                "registration_snapshot": {
                    "node_id": node_id,
                    "cluster_id": "cl_" + "B" * 26,
                    "removed": False,
                },
            }, fh)
        os.chmod(reg_path, 0o600)
        return {
            "fingerprint": fingerprint,
            "srv_ca_crt": srv_ca_crt,
            "srv_crt": srv_crt,
            "srv_key": srv_key,
            "cli_ca_crt": cli_ca_crt,
        }

    def _make_signed_release(self, work, version="4.0.1", binary_bytes=BINARY):
        key_pem, spki, keyid = openssl_keypair(work)
        files = [{
            "path": "bin/adsos4-agent",
            "size": len(binary_bytes),
            "mode": 0o755,
            "sha256": "sha256:" + hashlib.sha256(binary_bytes).hexdigest(),
        }]
        payload, digest = canonical_manifest_text(version=version, files=files)
        policy = operator_policy(
            release_version=version,
            expected_digest=digest,
            public_keys_spki_base64=[spki],
        )
        env_raw = envelope_text(payload, key_pem, keyid)
        return policy, env_raw, digest

    def test_agt03_upgrade_snapshots_and_auto_rolls_back_on_verification_failure(self):
        old_binary = b"#!/old-verified-adsos4-agent-4.0.0\n" + b"OLD" * 128
        old_unit = "[Unit]\nDescription=Old Agent 4.0.0\n[Service]\nExecStart=/usr/local/bin/adsos4-agent run\n"
        new_binary = BINARY

        for case_name, script_seq, expect_regex in (
            (
                "post_upgrade_status_version_mismatch",
                [
                    (0, "{}"),           # install-service
                    (0, ""),             # systemctl restart
                    (0, "active"),       # systemctl is-active
                    (0, json.dumps({     # status returns wrong version -> triggers rollback!
                        "registration_state": "registered",
                        "fingerprint": "PLACEHOLDER",
                        "registration_snapshot": {"node_id": "nd_" + "A" * 26},
                        "agent_version": "4.0.99",
                        "mtls_cert_present": True,
                        "cert_expires_at": "2030-01-01T00:00:00Z",
                    })),
                    (0, ""),             # rollback systemctl daemon-reload
                    (0, ""),             # rollback systemctl restart
                ],
                "agent_version",
            ),
            (
                "post_upgrade_service_not_active",
                [
                    (0, "{}"),           # install-service
                    (0, ""),             # systemctl restart
                    (3, "failed"),       # systemctl is-active -> failed -> triggers rollback!
                    (0, ""),             # rollback systemctl daemon-reload
                    (0, ""),             # rollback systemctl restart
                ],
                "active",
            ),
        ):
            with self.subTest(case=case_name), tempfile.TemporaryDirectory(prefix="adsos4-agt03-") as work:
                state_dir = os.path.join(work, "state")
                mtls = self._seed_enrolled_mtls_node(work, state_dir)
                fp = mtls["fingerprint"]
                policy, env_raw, digest = self._make_signed_release(work, version="4.0.1", binary_bytes=new_binary)
                policy_path = os.path.join(work, "policy.json")
                with open(policy_path, "w", encoding="utf-8") as fh:
                    json.dump(policy, fh)
                trust_path = os.path.join(work, "etc", "release-trust.json")
                inst.persist_release_trust(policy, trust_path)

                bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
                os.makedirs(os.path.dirname(bin_path), exist_ok=True)
                with open(bin_path, "wb") as fh:
                    fh.write(old_binary)
                os.chmod(bin_path, 0o755)

                unit_path = os.path.join(work, "etc", "systemd", "system", inst.SERVICE_NAME)
                os.makedirs(os.path.dirname(unit_path), exist_ok=True)
                with open(unit_path, "w", encoding="utf-8") as fh:
                    fh.write(old_unit)

                rollback_root = os.path.join(work, "var", "lib", "adsos4", "agent-rollback")

                staging = os.path.join(work, "staged")
                os.makedirs(os.path.join(staging, "candidate", "bin"), exist_ok=True)
                staged_bin = os.path.join(staging, "candidate", "bin", "adsos4-agent")
                with open(staged_bin, "wb") as fh:
                    fh.write(new_binary)
                os.chmod(staged_bin, 0o755)
                staged = {
                    "staging": staging,
                    "binary_path": staged_bin,
                    "binary_sha256": "sha256:" + hashlib.sha256(new_binary).hexdigest(),
                    "result": {"version": "4.0.1", "module_digest": digest},
                }

                real_script = []
                for rc, out_s in script_seq:
                    real_script.append((rc, out_s.replace("PLACEHOLDER", fp)))

                parsed = inst.build_parser().parse_args([
                    "upgrade",
                    "--version", "4.0.1",
                    "--policy", policy_path,
                    "--download-base-url", "https://dist.example/release/4.0.1/",
                    "--state-dir", state_dir,
                    "--binary-path", bin_path,
                    "--download-root", os.path.join(work, "dl"),
                    "--release-trust-file", trust_path,
                    "--rollback-root", rollback_root,
                ])
                parsed.unit_path = unit_path

                runner = FakeRunner(
                    script=real_script,
                    identities=[
                        {"active": True, "pid": 100, "sha256": "sha256:" + hashlib.sha256(old_binary).hexdigest()},
                        {"active": True, "pid": 200, "sha256": "sha256:" + hashlib.sha256(new_binary).hexdigest()},
                    ],
                )
                # Simulate install-service overwriting the unit file before restart.
                orig_run = runner.run

                def fake_run(argv):
                    if len(argv) >= 2 and argv[1] == "install-service":
                        with open(unit_path, "w", encoding="utf-8") as ufh:
                            ufh.write("[Unit]\nDescription=Broken 4.0.1 Unit\n")
                    return orig_run(argv)

                runner.run = fake_run

                now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
                with patch.object(inst, "_require_root"), patch.object(inst, "download_and_verify", return_value=staged):
                    with self.assertRaisesRegex(inst.Refused, expect_regex):
                        inst.run_upgrade(parsed, lambda _m: None, runner=runner, now_nanos=now_valid)

                # Snapshot directory MUST exist with metadata + old binary + old unit.
                snaps = os.listdir(rollback_root)
                self.assertEqual(len(snaps), 1)
                snap_dir = os.path.join(rollback_root, snaps[0])
                with open(os.path.join(snap_dir, "metadata.json"), "r", encoding="utf-8") as mfh:
                    snap_meta = json.load(mfh)
                self.assertEqual(snap_meta["binary_sha256"], "sha256:" + hashlib.sha256(old_binary).hexdigest())

                # Previous binary AND previous systemd unit MUST have been automatically restored!
                with open(bin_path, "rb") as bfh:
                    self.assertEqual(bfh.read(), old_binary)
                with open(unit_path, "r", encoding="utf-8") as ufh:
                    self.assertEqual(ufh.read(), old_unit)

                # Rollback MUST have executed daemon-reload and restarted the previous agent!
                self.assertIn(["systemctl", "daemon-reload"], runner.executed)
                restart_calls = [cmd for cmd in runner.executed if cmd == ["systemctl", "restart", inst.SERVICE_NAME]]
                self.assertGreaterEqual(len(restart_calls), 2)

    def test_agt06_upgrade_fails_closed_without_explicit_or_persisted_url(self):
        with tempfile.TemporaryDirectory(prefix="adsos4-agt06-fail-") as work:
            state_dir = os.path.join(work, "state")
            self._seed_enrolled_mtls_node(work, state_dir)
            policy, _, _ = self._make_signed_release(work, version="4.0.1")
            trust_path = os.path.join(work, "etc", "release-trust.json")
            inst.persist_release_trust(policy, trust_path)

            parsed = inst.build_parser().parse_args([
                "upgrade",
                "--version", "4.0.1",
                "--state-dir", state_dir,
                "--binary-path", os.path.join(work, "usr", "local", "bin", "adsos4-agent"),
                "--download-root", os.path.join(work, "dl"),
                "--release-trust-file", trust_path,
            ])
            now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
            with patch.object(inst, "_require_root"):
                with self.assertRaisesRegex(inst.Refused, "download-base-url|distribution"):
                    inst.run_upgrade(parsed, lambda _m: None, now_nanos=now_valid)

    def test_agt06_upgrade_node_mtls_manifest_and_artifact_download(self):
        import http.server
        import ssl as ssl_mod
        import threading

        with tempfile.TemporaryDirectory(prefix="adsos4-agt06-mtls-") as work:
            state_dir = os.path.join(work, "state")
            mtls = self._seed_enrolled_mtls_node(work, state_dir)
            fp = mtls["fingerprint"]
            policy, env_raw, digest = self._make_signed_release(work, version="4.0.1", binary_bytes=BINARY)
            trust_path = os.path.join(work, "etc", "release-trust.json")
            inst.persist_release_trust(policy, trust_path)

            seen_paths = []
            seen_peer_subjects = []
            manifest_body = json.dumps({
                "version": "4.0.1",
                "policy": policy,
                "envelope": json.loads(env_raw),
                "artifact_url": "/api/v1/node/agent-upgrade/artifact/4.0.1",
            }).encode("utf-8")

            class UpgradeHandler(http.server.BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    return

                def do_GET(self):
                    peer = self.connection.getpeercert()
                    seen_paths.append(self.path)
                    seen_peer_subjects.append(peer)
                    if self.path.startswith("/api/v1/node/agent-upgrade/manifest"):
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(manifest_body)))
                        self.end_headers()
                        self.wfile.write(manifest_body)
                        return
                    if self.path == "/api/v1/node/agent-upgrade/artifact/4.0.1":
                        self.send_response(200)
                        self.send_header("Content-Type", "application/octet-stream")
                        self.send_header("Content-Length", str(len(BINARY)))
                        self.end_headers()
                        self.wfile.write(BINARY)
                        return
                    self.send_response(404)
                    self.end_headers()

            httpd = http.server.HTTPServer(("127.0.0.1", 0), UpgradeHandler)
            port = httpd.server_address[1]
            ctx = ssl_mod.SSLContext(ssl_mod.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl_mod.TLSVersion.TLSv1_3
            ctx.load_cert_chain(certfile=mtls["srv_crt"], keyfile=mtls["srv_key"])
            ctx.load_verify_locations(cafile=mtls["cli_ca_crt"])
            ctx.verify_mode = ssl_mod.CERT_REQUIRED
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            t = threading.Thread(target=httpd.serve_forever, daemon=True)
            t.start()
            try:
                bin_path = os.path.join(work, "usr", "local", "bin", "adsos4-agent")
                unit_path = os.path.join(work, "etc", "systemd", "system", inst.SERVICE_NAME)
                os.makedirs(os.path.dirname(unit_path), exist_ok=True)
                with open(unit_path, "w", encoding="utf-8") as fh:
                    fh.write("[Service]\nExecStart=%s run --state-dir %s\n" % (bin_path, state_dir))
                rollback_root = os.path.join(work, "var", "lib", "adsos4", "agent-rollback")

                parsed = inst.build_parser().parse_args([
                    "upgrade",
                    "--version", "4.0.1",
                    "--layout", "node-mtls",
                    "--node-api-origin", "https://127.0.0.1:%d" % port,
                    "--node-api-ca-file", mtls["srv_ca_crt"],
                    "--state-dir", state_dir,
                    "--binary-path", bin_path,
                    "--download-root", os.path.join(work, "dl"),
                    "--release-trust-file", trust_path,
                    "--rollback-root", rollback_root,
                ])
                parsed.unit_path = unit_path

                status_json = json.dumps({
                    "registration_state": "registered",
                    "fingerprint": fp,
                    "registration_snapshot": {"node_id": "nd_" + "A" * 26},
                    "agent_version": "4.0.1",
                    "mtls_cert_present": True,
                    "cert_expires_at": "2030-01-01T00:00:00Z",
                    "nodewire_tls_hot_reload_supported": True,
                    "action_keys_loaded": True,
                })
                runner = FakeRunner(
                    script=[(0, "{}"), (0, ""), (0, "active"), (0, status_json)],
                    identities=[
                        {"active": False, "pid": 0},
                        {"active": True, "pid": 55, "sha256": "sha256:" + hashlib.sha256(BINARY).hexdigest()},
                    ],
                )
                now_valid = int(datetime.now(timezone.utc).timestamp()) * 10 ** 9
                with patch.object(inst, "_require_root"):
                    buf = StringIO()
                    with redirect_stdout(buf):
                        report = inst.run_upgrade(parsed, lambda _m: None, runner=runner, now_nanos=now_valid)
                self.assertTrue(report["upgraded"])
                self.assertTrue(report["ready"])
                self.assertEqual(report["agent_version"], "4.0.1")
                self.assertTrue(any(p.startswith("/api/v1/node/agent-upgrade/manifest") for p in seen_paths))
                self.assertIn("/api/v1/node/agent-upgrade/artifact/4.0.1", seen_paths)
                self.assertTrue(all(peer and peer.get("subject") for peer in seen_peer_subjects))
            finally:
                httpd.shutdown()
                httpd.server_close()


if __name__ == "__main__":
    unittest.main(verbosity=2)
