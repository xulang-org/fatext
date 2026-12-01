#!/usr/bin/env python3
"""End-to-end static site, deterministic hash, link integrity, and negative security gate for fatext v4.0."""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
import tempfile
from pathlib import Path

from build_site import build_site
from sign_static_artifacts import load_seed, verify_signed_file
from v4_crypto_ref import ed25519_pubkey_from_seed
from verify_relay_registry import load_and_verify_registry, verify_manifest_dict, verify_transparency_chain_entries
from verify_vectors import verify_all_vectors

ROOT = Path(__file__).resolve().parents[1]


def tree_digest(root: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            digests[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return digests


def check_no_legacy_server_code() -> None:
    for forbidden in ("server", "relayd", "config", "preview"):
        if (ROOT / forbidden).exists():
            raise AssertionError(f"legacy dynamic directory still exists: {forbidden}/")


def check_internal_links_and_no_js(www: Path) -> None:
    href_re = re.compile(r'href="(/[^"#?]*)(?:#([^"]*))?"')
    script_re = re.compile(r"<script\b", re.IGNORECASE)
    html_files = sorted(www.rglob("*.html"))
    assert len(html_files) >= 16, f"expected >= 16 rendered HTML pages, got {len(html_files)}"

    for hf in html_files:
        text = hf.read_text(encoding="utf-8")
        if script_re.search(text):
            raise AssertionError(f"zero-JS violation in {hf.relative_to(www)}")
        for m in href_re.finditer(text):
            target_path, frag = m.group(1), m.group(2)
            rel = target_path.lstrip("/")
            if not rel:
                cand = www / "index.html"
            elif (www / rel).is_dir():
                cand = www / rel / "index.html"
            else:
                cand = www / rel
            if not cand.is_file():
                raise AssertionError(f"broken internal link in {hf.relative_to(www)}: {target_path} -> {cand}")
            if frag:
                target_html = cand.read_text(encoding="utf-8")
                if f'id="{frag}"' not in target_html:
                    raise AssertionError(f"missing anchor #{frag} in {cand.relative_to(www)} (linked from {hf.relative_to(www)})")


def check_negative_registry_guards() -> None:
    relays, revoked = load_and_verify_registry(ROOT / "registry", now_ts=1796003600, min_pow_bits=22)
    revoked_ids = {r["relay_id"] for r in revoked}
    sample = copy.deepcopy(relays[0])

    # 1. Tampered endpoint must fail operator_sig check
    bad_ep = copy.deepcopy(sample)
    bad_ep["endpoints"]["udp"] = "evil.invalid:9999"
    try:
        verify_manifest_dict(bad_ep, revoked_ids, now_ts=1796003600)
        raise AssertionError("accepted tampered endpoint manifest")
    except ValueError:
        pass

    # 2. Expired manifest must be rejected
    try:
        verify_manifest_dict(sample, revoked_ids, now_ts=sample["expires_at"] + 1)
        raise AssertionError("accepted expired manifest")
    except ValueError:
        pass

    # 3. Revoked relay ID must be rejected
    try:
        verify_manifest_dict(sample, revoked_ids | {sample["relay_id"]}, now_ts=1796003600)
        raise AssertionError("accepted revoked relay manifest")
    except ValueError:
        pass

    # 4. Tampered relays.json bytes must fail Ed25519 signature verification
    seed = load_seed(None)
    pub32 = ed25519_pubkey_from_seed(seed)
    with tempfile.TemporaryDirectory() as tmp_s:
        tmp_www = Path(tmp_s) / "www"
        build_site(tmp_www)
        assert verify_signed_file(tmp_www / ".well-known" / "relays.json", pub32, b"fatext-v4-relays-registry\n")
        assert verify_signed_file(tmp_www / ".well-known" / "relays-chain.json", pub32, b"fatext-v4-relays-chain\n")
        chain_doc = json.loads((tmp_www / ".well-known" / "relays-chain.json").read_text(encoding="utf-8"))
        head_ent = verify_transparency_chain_entries(chain_doc["entries"], pub32)
        rel_doc = json.loads((tmp_www / ".well-known" / "relays.json").read_text(encoding="utf-8"))
        assert rel_doc["registry_hash"] == head_ent["registry_hash"]
        assert rel_doc["prev_registry_hash"] == head_ent["prev_registry_hash"]

        # 5. Broken prev_registry_hash link must fail transparency chain verification
        broken_entries = copy.deepcopy(chain_doc["entries"])
        broken_entries[5]["prev_registry_hash"] = "f" * 64
        try:
            verify_transparency_chain_entries(broken_entries, pub32)
            raise AssertionError("accepted broken prev_registry_hash chain")
        except ValueError:
            pass

        # 6. Split-view equivocation at pinned epoch must raise ERR_REGISTRY_EQUIVOCATION
        try:
            verify_transparency_chain_entries(chain_doc["entries"], pub32, pinned_epoch=12, pinned_hash="a" * 64)
            raise AssertionError("accepted split-view equivocated chain")
        except ValueError as exc:
            assert "ERR_REGISTRY_EQUIVOCATION" in str(exc)

        # 7. Missing witness quorum (< 2 valid independent cosigs) must raise ERR_WITNESS_QUORUM
        under_quorum = copy.deepcopy(chain_doc["entries"])
        under_quorum[-1]["witness_cosigs"] = under_quorum[-1]["witness_cosigs"][:1]
        try:
            verify_transparency_chain_entries(under_quorum, pub32)
            raise AssertionError("accepted under-quorum witness_cosigs")
        except ValueError as exc:
            assert "ERR_WITNESS_QUORUM" in str(exc)
        assert verify_signed_file(tmp_www / "dl" / "SHA256SUMS", pub32, b"fatext-v4-release-sums\n")

        rj = tmp_www / ".well-known" / "relays.json"
        rj.write_bytes(rj.read_bytes() + b" ")
        assert not verify_signed_file(rj, pub32, b"fatext-v4-relays-registry\n")


def main() -> int:
    check_no_legacy_server_code()
    verify_all_vectors(ROOT / "vectors")

    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        w1 = Path(t1) / "www"
        w2 = Path(t2) / "www"
        build_site(w1)
        build_site(w2)
        d1 = tree_digest(w1)
        d2 = tree_digest(w2)
        if d1 != d2:
            raise AssertionError("non-deterministic static site build output")
        check_internal_links_and_no_js(w1)

        # Validate all emitted JSON files parse cleanly
        for jf in sorted(w1.rglob("*.json")):
            json.loads(jf.read_text(encoding="utf-8"))

    check_negative_registry_guards()
    print("PASS test_static_site: zero-server, deterministic build, zero-JS, internal links, vectors & negative registry guards all OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
