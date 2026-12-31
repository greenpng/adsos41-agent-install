#!/usr/bin/env python3
"""AdsOS 4.1 公开投影白名单、SHA-256 / Git Blob SHA-1 / 私有源提交校验及 Runner 静态护栏。

Zero external dependencies (Python 3 stdlib only), works identically both inside the
AdsOS 4.1 umbrella workspace (verifying private sibling commits when present) and
standalone on GitHub Actions Hosted Runners.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Zero-Antifraud-Internal-Leakage Gate (Wave 3 Lane N):
# Tier 1 tokens represent internal antifraud scoring, verdicts, detection rules,
# thresholds, admin/ops endpoints, or service secrets and are STRICTLY FORBIDDEN
# in EVERY file of the public repository (zero exemptions).
FORBIDDEN_AF_INTERNAL_TOKENS: tuple[str, ...] = (
    "__GR_VTID__",
    "probe_completeness",
    "risk_bps",
    "confidence_bps",
    "bot_verdict",
    "real_curves",
    "rpa_score",
    "silicon_mismatch",
    "webdriver_own",
    "high_ctr_snapshot",
    "cpa_anomalous_conversion_latency",
    "af_internal_reason",
    "probe_secret",
    "x-internal-service-token",
    "gr-service",
    "gr-probe-core",
    "gr-probe-plane",
    "gr-probe-store",
    "sealed_evidence_replayed",
)

# Tier 2 tokens are opaque client/wire transport pass-through names used ONLY by
# the audited runtime wire bridge and wire-contract test harnesses. They are
# STRICTLY FORBIDDEN in all docs, tutorials, examples, manifests, checklists,
# CMS plugins, and non-bridge SDKs.
FORBIDDEN_AF_TRANSPORT_TOKENS: tuple[str, ...] = (
    "__GR_BOOT__",
    "__GR_SEAL_GRANT__",
    "__GR_SESSION_ID__",
    "GRSeal",
    "sealed_evidence",
    "X-Adsos-Sealed-Evidence",
    "probe_session_id",
)

AF_TRANSPORT_BRIDGE_FILES: frozenset[str] = frozenset({
    "v4/websdk/assets/adsos.js",
    "v4/websdk/assets/adsos-vast.js",
    "v4/websdk/assets/adsosBidAdapter.js",
    "v4/websdk/assets/adsos-prebid-adapter.js",
    "v4/sdks/cocos-creator/src/AdsosClient.ts",
    "tools/sdk_wire_contract_proxy.mjs",
    "tools/real_multi_sdk_live_runner.mjs",
    "tools/websdk_browser_e2e.mjs",
})

BINARY_SCAN_SKIP_SUFFIXES: frozenset[str] = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".zip", ".tar", ".gz", ".mp4", ".webm", ".wasm", ".jar", ".aar",
})

_AF_TIER1_RE = re.compile("|".join(re.escape(t) for t in FORBIDDEN_AF_INTERNAL_TOKENS), re.IGNORECASE)
_AF_TIER2_RE = re.compile("|".join(re.escape(t) for t in FORBIDDEN_AF_TRANSPORT_TOKENS), re.IGNORECASE)


def scan_antifraud_leakage(root: Path, kind: str) -> tuple[list[str], int]:
    """Scan all text/source/doc/example files in the public repo for internal antifraud leakage."""
    findings: list[str] = []
    scanned = 0
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.is_symlink():
            continue
        rel = p.relative_to(root).as_posix()
        if ".git" in p.relative_to(root).parts or "__pycache__" in p.relative_to(root).parts:
            continue
        if rel in {"tools/check_public.py", "publication.json"}:
            continue
        if p.suffix.lower() in BINARY_SCAN_SKIP_SUFFIXES:
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        scanned += 1

        t1_hits = sorted({m.group(0) for m in _AF_TIER1_RE.finditer(text)})
        if t1_hits:
            findings.append(
                f"antifraud internal leakage (tier-1 forbidden everywhere) in {rel}: {', '.join(t1_hits)}"
            )

        if kind == "ad-sdk" and rel not in AF_TRANSPORT_BRIDGE_FILES:
            t2_hits = sorted({m.group(0) for m in _AF_TIER2_RE.finditer(text)})
            if t2_hits:
                findings.append(
                    f"antifraud transport token leakage (forbidden in docs/examples/plugins/SDKs) in {rel}: {', '.join(t2_hits)}"
                )
    return findings, scanned

PRIVATE_SIBLING_BY_KIND = {
    "ad-sdk": "ad-display",
    "agent-install": "cluster-agent",
}

EXPECTED_REPO_BY_KIND = {
    "agent-install": "greenpng/adsos41-agent-install",
    "ad-sdk": "greenpng/adsos41-ad-sdk",
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_blob_sha1(data: bytes) -> str:
    header = f"blob {len(data)}\0".encode("ascii")
    return hashlib.sha1(header + data).hexdigest()


def _discover_private_repo(root: Path, kind: str, override: Path | None = None) -> Path | None:
    if override is not None:
        p = override.resolve()
        return p if (p / ".git").exists() else None
    sibling_name = PRIVATE_SIBLING_BY_KIND.get(kind)
    if not sibling_name:
        return None
    # Typical umbrella layout: <umbrella>/public/<repo> -> <umbrella>/services/<private>
    if len(root.parents) >= 2:
        cand = root.parents[1] / "services" / sibling_name
        if (cand / ".git").exists():
            return cand.resolve()
    return None


def _git_rev_parse_verify(repo: Path, spec: str) -> tuple[bool, str]:
    res = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "--verify", spec],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        return False, (res.stderr or res.stdout).strip()
    return True, res.stdout.strip()


def _git_cat_file_batch_sha256(repo: Path, specs: list[str]) -> dict[str, tuple[str | None, str | None]]:
    """Batch-read Git blobs via `git cat-file --batch` and return {spec: (blob_sha, content_sha256)}."""
    if not specs:
        return {}
    proc = subprocess.Popen(
        ["git", "-C", str(repo), "cat-file", "--batch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None
    payload = ("\n".join(specs) + "\n").encode("utf-8")
    proc.stdin.write(payload)
    proc.stdin.close()

    results: dict[str, tuple[str | None, str | None]] = {}
    for spec in specs:
        header_line = proc.stdout.readline()
        if not header_line:
            results[spec] = (None, None)
            continue
        header = header_line.decode("utf-8", errors="replace").rstrip("\n")
        parts = header.split()
        if len(parts) == 2 and parts[1] == "missing":
            results[spec] = (None, None)
            continue
        if len(parts) < 3:
            results[spec] = (None, None)
            continue
        obj_sha, obj_type, size_str = parts[0], parts[1], parts[2]
        size = int(size_str)
        body = proc.stdout.read(size)
        _ = proc.stdout.read(1)  # trailing LF
        if obj_type != "blob" or len(body) != size:
            results[spec] = (None, None)
            continue
        results[spec] = (obj_sha, sha256_bytes(body))

    proc.wait()
    return results


def check(root: Path, private_repo_override: Path | None = None) -> tuple[list[str], dict]:
    errors: list[str] = []
    pub_path = root / "publication.json"
    if not pub_path.is_file():
        return ["missing publication.json"], {}
    publication = json.loads(pub_path.read_text(encoding="utf-8"))
    kind = publication.get("kind", "")
    expected_repo = EXPECTED_REPO_BY_KIND.get(kind)
    if not expected_repo:
        errors.append(f"unknown publication kind: {kind!r}")
        return errors, {}
    if publication.get("repository") != expected_repo or publication.get("visibility") != "public":
        errors.append("public destination mismatch")

    private_repo = _discover_private_repo(root, kind, private_repo_override)
    private_head: str | None = None
    if private_repo is not None:
        ok_head, head_out = _git_rev_parse_verify(private_repo, "HEAD")
        if not ok_head or not HEX40_RE.match(head_out):
            errors.append(f"failed to resolve current HEAD in {private_repo.name}: {head_out}")
        else:
            private_head = head_out

    top_source_commit = publication.get("source_commit")
    if top_source_commit is not None:
        if not isinstance(top_source_commit, str) or not HEX40_RE.match(top_source_commit):
            errors.append(f"invalid source_commit (must be 40-char lowercase hex): {top_source_commit!r}")
        elif private_repo is not None:
            ok, detail = _git_rev_parse_verify(private_repo, f"{top_source_commit}^{{commit}}")
            if not ok:
                errors.append(f"source_commit does not resolve in {private_repo.name}: {top_source_commit} ({detail})")
            elif private_head is not None and top_source_commit != private_head:
                errors.append(
                    f"stale publication.json source_commit against {private_repo.name} HEAD "
                    f"(manifest={top_source_commit} head={private_head}; run tools/sync_public.py)"
                )

    v4_source_commit = publication.get("v4_source_commit")
    if v4_source_commit is not None:
        if not isinstance(v4_source_commit, str) or not HEX40_RE.match(v4_source_commit):
            errors.append(f"invalid v4_source_commit (must be 40-char lowercase hex): {v4_source_commit!r}")
        elif private_repo is not None:
            ok, detail = _git_rev_parse_verify(private_repo, f"{v4_source_commit}^{{commit}}")
            if not ok:
                errors.append(f"v4_source_commit does not resolve in {private_repo.name}: {v4_source_commit} ({detail})")
            elif private_head is not None and v4_source_commit != private_head:
                errors.append(
                    f"stale publication.json v4_source_commit against {private_repo.name} HEAD "
                    f"(manifest={v4_source_commit} head={private_head}; run tools/sync_public.py)"
                )

    allowed: set[str] = set()
    distribution = {
        "README.md",
        "AGENTS.md",
        ".gitignore",
        "tools/check_public.py",
        ".github/workflows/checks.yml",
        ".github/workflows/v4-checks.yml",
        "runner-acceptance.md",
    }
    distribution |= (
        {"tests/test_template.py"}
        if kind == "agent-install"
        else {
            "LICENSE",
            "NOTICE.md",
            "tools/websdk_browser_e2e.mjs",
            "tools/safari_real_webdriver_e2e.mjs",
            "tools/test_miniprogram_cocos_offerwall.mjs",
            "tools/test_cms_plugins.mjs",
            "tools/sdk_wire_contract_proxy.mjs",
            "tools/real_multi_sdk_live_runner.mjs",
            "tools/live_ad_effects_and_t18_runner.mjs",
        }
    )

    source_items_for_private: list[tuple[str, str, str, str, str]] = []
    seen_commits: dict[str, bool] = {}

    for item in publication.get("files", []):
        rel = item.get("path", "")
        if not rel or rel.startswith("/") or any(p in {"", ".", ".."} for p in rel.split("/")):
            errors.append("unsafe public file path")
            continue
        if rel.startswith("legacy-v3/"):
            errors.append("legacy-v3 forbidden in 4.1 public repo: " + rel)
            continue
        if rel in allowed:
            errors.append("duplicate public path: " + rel)
        allowed.add(rel)

        path = root / rel
        if path.is_symlink() or not path.is_file():
            errors.append("missing or linked public input: " + rel)
            continue

        data = path.read_bytes()
        expected_sha256 = item.get("sha256", "")
        if not isinstance(expected_sha256, str) or not HEX64_RE.match(expected_sha256):
            errors.append("invalid sha256 format: " + rel)
        elif sha256_bytes(data) != expected_sha256:
            errors.append("public bytes drift (sha256): " + rel)

        item_type = item.get("type")
        if item_type == "source":
            origin = item.get("source_path", "")
            if kind == "agent-install":
                v4_ok = origin in {"src/install/adsos4_agent_install.py", "src/install/install_test.py"} and rel == origin[len("src/"):]
                if not v4_ok:
                    errors.append("private source outside approved projection: " + rel)
            else:
                v4_ok = origin.startswith(("src/sdks/", "src/websdk/assets/", "src/plugins/")) and rel == "v4/" + origin[len("src/"):]
                if not v4_ok:
                    errors.append("private source outside approved projection: " + rel)

            src_commit = item.get("source_commit", "")
            git_blob = item.get("git_blob", "")
            if not isinstance(src_commit, str) or not HEX40_RE.match(src_commit):
                errors.append(f"invalid source_commit (want 40-hex): {rel} ({src_commit!r})")
                continue
            if not isinstance(git_blob, str) or not HEX40_RE.match(git_blob):
                errors.append(f"invalid git_blob (want 40-hex): {rel} ({git_blob!r})")
                continue

            computed_blob = git_blob_sha1(data)
            if computed_blob != git_blob:
                errors.append(f"git_blob mismatch on disk: {rel} (disk={computed_blob} manifest={git_blob})")
                continue

            if private_repo is not None:
                source_items_for_private.append((rel, origin, src_commit, git_blob, expected_sha256))
        elif item_type != "distribution" or rel not in distribution:
            errors.append("unapproved distribution file: " + rel)

    # Verify every source file against private sibling repository when present on disk.
    private_verified = 0
    if private_repo is not None and source_items_for_private:
        # 1. Verify each distinct source_commit resolves as a commit object AND equals private repo's current HEAD.
        for rel, _, src_commit, _, _ in source_items_for_private:
            if src_commit not in seen_commits:
                ok, detail = _git_rev_parse_verify(private_repo, f"{src_commit}^{{commit}}")
                seen_commits[src_commit] = ok
                if not ok:
                    errors.append(f"source_commit not found in {private_repo.name}: {src_commit} ({detail})")
            if private_head is not None and src_commit != private_head:
                errors.append(
                    f"stale source_commit for {rel} against {private_repo.name} HEAD "
                    f"(file_source_commit={src_commit} head={private_head}; run tools/sync_public.py)"
                )

        # 2. Verify <source_commit>:<source_path> via `git rev-parse --verify` AND verify exact bytes via `git cat-file --batch`.
        valid_specs: list[tuple[str, str, str, str, str, str]] = []
        for rel, origin, src_commit, git_blob, expected_sha256 in source_items_for_private:
            if not seen_commits.get(src_commit, False):
                continue
            spec = f"{src_commit}:{origin}"
            ok, resolved_blob = _git_rev_parse_verify(private_repo, spec)
            if not ok:
                errors.append(f"private source missing at commit: {rel} ({spec}: {resolved_blob})")
                continue
            if resolved_blob != git_blob:
                errors.append(f"private git_blob mismatch: {rel} (private={resolved_blob} manifest={git_blob})")
                continue
            valid_specs.append((spec, rel, origin, src_commit, git_blob, expected_sha256))

        batch_map = _git_cat_file_batch_sha256(private_repo, [row[0] for row in valid_specs])
        for spec, rel, _origin, _src_commit, git_blob, expected_sha256 in valid_specs:
            blob_sha, blob_sha256 = batch_map.get(spec, (None, None))
            if blob_sha != git_blob or blob_sha256 != expected_sha256:
                errors.append(
                    f"private source bytes mismatch: {rel} ({spec}: private_sha256={blob_sha256} manifest_sha256={expected_sha256})"
                )
            else:
                private_verified += 1

    actual = {
        p.relative_to(root).as_posix()
        for p in root.rglob("*")
        if (p.is_file() or p.is_symlink())
        and not ({".git", "__pycache__"} & set(p.relative_to(root).parts))
    }
    expected_files = allowed | {"publication.json"}
    if actual != expected_files:
        extra = sorted(actual - expected_files)
        missing = sorted(expected_files - actual)
        detail_parts = []
        if extra:
            detail_parts.append("extra=" + ",".join(extra[:10]))
        if missing:
            detail_parts.append("missing=" + ",".join(missing[:10]))
        errors.append("unlisted or missing public files" + (f" ({'; '.join(detail_parts)})" if detail_parts else ""))

    workflows = list((root / ".github/workflows").glob("*.yml"))
    if not workflows:
        errors.append("missing hosted Runner configuration")
    for workflow in workflows:
        text = workflow.read_text(encoding="utf-8")
        for forbidden in (
            "self-hosted",
            "pull_request_target",
            "workflow_run",
            "secrets.",
            "write-all",
            "contents: write",
            "id-token: write",
            "sudo ",
        ):
            if forbidden in text:
                errors.append("unsafe Runner capability: " + forbidden)
        if "contents: read" not in text or "workflow_dispatch:" not in text:
            errors.append("workflow must be explicit manual dispatch with read-only token")
        if "persist-credentials: false" not in text or "timeout-minutes:" not in text:
            errors.append("missing credential persistence/timeout guard")
        for line in text.splitlines():
            if "uses:" in line and not re.search(r"uses: [\w./-]+@[0-9a-f]{40}(?:\s|$)", line):
                errors.append("action is not pinned to full commit")

    af_errors, af_scanned = scan_antifraud_leakage(root, kind)
    errors.extend(af_errors)

    meta = {
        "kind": kind,
        "root": str(root),
        "total_files": len(allowed),
        "source_files": sum(1 for f in publication.get("files", []) if f.get("type") == "source"),
        "private_repo": str(private_repo) if private_repo else None,
        "private_verified": private_verified,
        "af_leakage_scanned": af_scanned,
        "af_leakage_findings": len(af_errors),
    }
    return errors, meta


def _run_self_test() -> int:
    """Fail-closed self-test proving Tier-1 and Tier-2 antifraud leakage tokens are caught."""
    import tempfile

    with tempfile.TemporaryDirectory(prefix="adsos4-check-public-selftest-") as td:
        tmp = Path(td)
        (tmp / "v4" / "sdks" / "examples").mkdir(parents=True)
        (tmp / "v4" / "websdk" / "assets").mkdir(parents=True)
        (tmp / "README.md").write_text("# Clean Guide\nSafe L1/L2/L3 tokens.\n", encoding="utf-8")
        (tmp / "v4" / "sdks" / "examples" / "clean.json").write_text('{"schema":"adsos.ad-style/v1"}\n', encoding="utf-8")
        clean_err, clean_n = scan_antifraud_leakage(tmp, "ad-sdk")
        assert clean_n == 2 and not clean_err, f"clean self-test failed: {clean_err}"

        # Tier-1 leak even inside an audited bridge file MUST fail closed
        (tmp / "v4" / "websdk" / "assets" / "adsos.js").write_text("const score = payload.risk_bps;\n", encoding="utf-8")
        # Tier-2 leak inside docs/examples MUST fail closed
        (tmp / "v4" / "sdks" / "examples" / "bad.html").write_text("<script>window.__GR_BOOT__={};</script>\n", encoding="utf-8")
        bad_err, _ = scan_antifraud_leakage(tmp, "ad-sdk")
        assert len(bad_err) == 2, f"expected 2 leakage findings, got {len(bad_err)}: {bad_err}"
        assert any("risk_bps" in e for e in bad_err), f"missing tier-1 risk_bps finding: {bad_err}"
        assert any("__GR_BOOT__" in e for e in bad_err), f"missing tier-2 __GR_BOOT__ finding: {bad_err}"
    print("SELF-TEST PASS: check_public.py zero-antifraud-leakage gate (tier-1 + tier-2 fail-closed)")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify AdsOS 4.1 public projection manifest, Git blobs, private source commits, zero-antifraud-leakage, and Runner guards.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Path to public repository root")
    parser.add_argument("--private-repo", type=Path, default=None, help="Optional explicit path to private sibling source repository")
    parser.add_argument("--self-test", action="store_true", help="Run fail-closed self-test for the zero-antifraud-leakage gate")
    args = parser.parse_args(argv)

    if args.self_test:
        return _run_self_test()

    root = args.root.resolve()
    errors, meta = check(root, args.private_repo)
    for error in errors:
        print("FAIL:", error)
    if not errors:
        priv_note = (
            f"private_verified={meta['private_verified']}/{meta['source_files']}"
            if meta.get("private_repo")
            else "private_repo=standalone"
        )
        print(
            f"PASS: 4.1 public projection, zero-antifraud-leakage ({meta.get('af_leakage_scanned')} files / 0 findings), "
            f"and hosted Runner guards (kind={meta.get('kind')} files={meta.get('total_files')} {priv_note}); install/display NOT TESTED"
        )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
