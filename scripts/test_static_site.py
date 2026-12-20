#!/usr/bin/env python3
"""End-to-end static site, deterministic hash, link integrity, and negative security gate for fatext v4.0."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

from build_site import build_site
from sign_static_artifacts import load_pinned_official_pub, load_seed, verify_signed_file
from v4_crypto_ref import DEFAULT_OFFICIAL_ED25519_SEED, ed25519_fingerprint, ed25519_pubkey_from_seed, jcs_bytes
from verify_relay_registry import (
    build_transparency_chain,
    load_and_verify_registry,
    merge_microlog_states,
    verify_manifest_dict,
    verify_microlog_chain,
    verify_microlog_state,
    verify_transparency_chain_entries,
)
from verify_vectors import verify_all_vectors

ROOT = Path(__file__).resolve().parents[1]
BUILTIN_REGISTRY_HASH = "f4aa6f56cc8301df9e8aee7fbf92d6177063f6cc36af7e4de8c8230d5c698765"


class _TableColumnChecker(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tables: list[tuple[list[int], list[list[int]]]] = []
        self._cur_head: list[int] = []
        self._cur_body: list[list[int]] = []
        self._in_thead = False
        self._in_tbody = False
        self._th_count = 0
        self._td_count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "table":
            self._cur_head = []
            self._cur_body = []
        elif tag == "thead":
            self._in_thead = True
        elif tag == "tbody":
            self._in_tbody = True
        elif tag == "tr":
            self._th_count = 0
            self._td_count = 0
        elif tag == "th" and self._in_thead:
            self._th_count += 1
        elif tag == "td" and self._in_tbody:
            self._td_count += 1

    def handle_endtag(self, tag: str) -> None:
        if tag == "thead":
            self._in_thead = False
        elif tag == "tbody":
            self._in_tbody = False
        elif tag == "tr":
            if self._in_thead:
                self._cur_head.append(self._th_count)
            elif self._in_tbody:
                self._cur_body.append([self._td_count])
        elif tag == "table":
            self.tables.append((self._cur_head, self._cur_body))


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


def check_internal_links_and_rendered_html(www: Path) -> None:
    href_re = re.compile(r'href="(/[^"#?]*)(?:#([^"]*))?"')
    script_re = re.compile(r"<script\b", re.IGNORECASE)
    pre_re = re.compile(r"<pre\b[^>]*>.*?</pre>", re.DOTALL | re.IGNORECASE)
    meta_desc_re = re.compile(r'<meta\s+name="description"\s+content="([^"]*)"')
    leaked_latex_re = re.compile(
        r"\\(?:mathbb|mathcal|frac|tfrac|text\{|ell\b|pmod\b|xleftarrow|stackrel|square\b)"
    )

    html_files = sorted(www.rglob("*.html"))
    assert len(html_files) >= 16, f"expected >= 16 rendered HTML pages, got {len(html_files)}"

    for hf in html_files:
        rel_name = hf.relative_to(www).as_posix()
        text = hf.read_text(encoding="utf-8")
        if script_re.search(text):
            raise AssertionError(f"zero-JS violation in {rel_name}")

        # Table column integrity
        checker = _TableColumnChecker()
        checker.feed(text)
        for head_counts, body_rows in checker.tables:
            if head_counts:
                expected_cols = head_counts[0]
                for row_counts in body_rows:
                    if row_counts[0] != expected_cols:
                        raise AssertionError(
                            f"table column mismatch in {rel_name}: header={expected_cols}, row={row_counts[0]}"
                        )

        # No leaked markdown or LaTeX outside <pre>
        no_pre = pre_re.sub("", text)
        if "](http" in no_pre or "](/" in no_pre:
            raise AssertionError(f"unrendered Markdown link syntax in {rel_name}")
        if "**" in no_pre:
            raise AssertionError(f"unrendered Markdown bold syntax in {rel_name}")
        if leaked_latex_re.search(no_pre):
            raise AssertionError(f"leaked raw LaTeX command in {rel_name}")

        m_desc = meta_desc_re.search(text)
        if m_desc and ("\\" in m_desc.group(1) or "$" in m_desc.group(1)):
            raise AssertionError(f"unrendered LaTeX in meta description of {rel_name}: {m_desc.group(1)}")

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
                raise AssertionError(f"broken internal link in {rel_name}: {target_path} -> {cand}")
            if frag:
                target_html = cand.read_text(encoding="utf-8")
                if f'id="{frag}"' not in target_html:
                    raise AssertionError(f"missing anchor #{frag} in {cand.relative_to(www)} (linked from {rel_name})")

    # Verify active nav marker uses aria-current="page" matching CSS
    for section_page in ("specs/index.html", "proofs/index.html", "relays/index.html", "vectors/index.html", "dl/index.html"):
        page_text = (www / section_page).read_text(encoding="utf-8")
        assert 'aria-current="page"' in page_text, f"missing aria-current=\"page\" on {section_page}"

    # Verify split ordered lists preserve numbering via start="N"
    p2p_html = (www / "specs" / "05-p2p-wire-v5" / "index.html").read_text(encoding="utf-8")
    assert 'start="2"' in p2p_html and 'start="3"' in p2p_html, "ordered list numbering lost in 05-p2p-wire-v5"
    id_html = (www / "specs" / "01-identity-microlog" / "index.html").read_text(encoding="utf-8")
    assert 'start="3"' in id_html, "ordered list numbering lost in 01-identity-microlog"

    # Verify llms.txt preserves identifiers and includes all machine-readable endpoints
    llms_txt = (www / "llms.txt").read_text(encoding="utf-8")
    for required_tok in ("pk_id", "ftx_", "key_boxes", "relays-chain.json", "/vectors/", "/dl/SHA256SUMS"):
        assert required_tok in llms_txt, f"llms.txt missing expected token {required_tok!r}"

    # Verify Proofs 07 and 08 match Proof 04's ML-KEM-768 bound (no stale 2^252 bound)
    for pf in ("07-pqxdh-forward-secrecy-and-blind-mailbox-proof", "08-pq-treekem-and-bft-rekey-proof"):
        p_html = (www / "proofs" / pf / "index.html").read_text(encoding="utf-8")
        assert "δ<sub><span class=\"mrm\">ML-KEM-768</span></sub>" in p_html, f"missing delta_ML-KEM-768 bound in {pf}"
        assert "<span class=\"mnum\">q<sub>D</sub></span><span class=\"mden\">2<sup>252</sup></span>" not in p_html, (
            f"stale q_D / 2^252 bound still present in {pf}"
        )


def check_production_key_and_microlog_guards() -> None:
    prev_env = os.environ.pop("FATEXT_OFFICIAL_KEY_SEED_HEX", None)
    try:
        try:
            load_seed(None, production=True)
            raise AssertionError("production load_seed accepted missing key")
        except ValueError as exc:
            assert "ERR_PRODUCTION_DEV_KEY" in str(exc)

        os.environ["FATEXT_OFFICIAL_KEY_SEED_HEX"] = DEFAULT_OFFICIAL_ED25519_SEED.hex()
        try:
            load_seed(None, production=True)
            raise AssertionError("production load_seed accepted public repository dev key")
        except ValueError as exc:
            assert "ERR_PRODUCTION_DEV_KEY" in str(exc)

        # Production mode with a non-dev official key must still refuse silent dev witness fallback
        alt_seed = hashlib.sha3_256(b"test-only-non-dev-official-key").digest()
        os.environ["FATEXT_OFFICIAL_KEY_SEED_HEX"] = alt_seed.hex()
        relays, revoked = load_and_verify_registry(ROOT / "registry", now_ts=1796003600, min_pow_bits=22)
        try:
            build_transparency_chain(
                ROOT / "registry",
                relays,
                revoked,
                0,
                1796003600,
                alt_seed,
                witness_seeds=None,
                precollected_cosigs={},
                production=True,
            )
            raise AssertionError("production build_transparency_chain silently fell back to dev witness seeds")
        except ValueError as exc:
            assert "ERR_PRODUCTION_DEV_WITNESS" in str(exc)

        with tempfile.TemporaryDirectory() as tmp_prod:
            try:
                build_site(Path(tmp_prod) / "www", production=True)
                raise AssertionError("production build_site succeeded without precollected witness cosigs")
            except ValueError as exc:
                assert "ERR_PRODUCTION_DEV_WITNESS" in str(exc)
    finally:
        os.environ.pop("FATEXT_OFFICIAL_KEY_SEED_HEX", None)
        if prev_env is not None:
            os.environ["FATEXT_OFFICIAL_KEY_SEED_HEX"] = prev_env

    # Full microlog event checks (recovery_commit, recover, duplicate anchor lock, wrong preimage, revoke rejection)
    rec_vec = json.loads((ROOT / "vectors" / "did_plc_recovery_vectors.json").read_text(encoding="utf-8"))
    aid = rec_vec["agent_id"]
    rc_chain = rec_vec["chains"]["cold_recovered_chain"]
    tb_chain = rec_vec["chains"]["terminal_tombstone_chain"]

    st = verify_microlog_state(aid, rc_chain, min_pow_bits=12)
    assert st["recovery_count"] == 1 and st["kv"] == 3 and not st["revoked"]

    # Duplicate recovery_commit must raise ERR_MICROLOG_RECOVERY_LOCKED
    dup_anchor = copy.deepcopy(rec_vec["chains"]["anchor_chain"])
    second_rc = copy.deepcopy(dup_anchor[1])
    second_rc["seq"] = 2
    second_rc["prev_hash"] = hashlib.sha3_256(jcs_bytes(dup_anchor[1])).hexdigest()
    dup_anchor.append(second_rc)
    try:
        verify_microlog_state(aid, dup_anchor, min_pow_bits=12)
        raise AssertionError("accepted duplicate recovery_commit")
    except ValueError as exc:
        assert "ERR_MICROLOG_RECOVERY_LOCKED" in str(exc)

    # Wrong pk_recovery preimage must raise ERR_MICROLOG_RECOVERY_KEY
    bad_rec = copy.deepcopy(rc_chain)
    bad_rec[2]["pk_recovery"] = bad_rec[2]["pk_id"]
    try:
        verify_microlog_state(aid, bad_rec, min_pow_bits=12)
        raise AssertionError("accepted mismatched pk_recovery preimage")
    except ValueError as exc:
        assert "ERR_MICROLOG_RECOVERY_KEY" in str(exc)

    # Active public relay microlog verification must reject revoked chain
    try:
        verify_microlog_chain(aid, tb_chain, min_pow_bits=12)
        raise AssertionError("verify_microlog_chain accepted revoked microlog")
    except ValueError:
        pass

    # Conflicting double-revoke CRDT merge must be commutative, associative & idempotent
    base_Rev = verify_microlog_state(aid, tb_chain, min_pow_bits=12)
    rev_a = copy.deepcopy(base_Rev)
    rev_a["head_hash"] = "1" * 64
    rev_a["revoke_reason"] = "emergency-controller"
    rev_a["successor_id"] = "ftx_11111111111111111111"
    rev_b = copy.deepcopy(base_Rev)
    rev_b["head_hash"] = "9" * 64
    rev_b["revoke_reason"] = "compromised"
    rev_b["successor_id"] = "ftx_99999999999999999999"
    rev_c = copy.deepcopy(base_Rev)
    rev_c["head_hash"] = "5" * 64
    rev_c["revoke_reason"] = "alt-reason"
    rev_c["successor_id"] = None

    ab = merge_microlog_states(rev_a, rev_b)
    ba = merge_microlog_states(rev_b, rev_a)
    assert ab == ba, "double-revoke merge is not commutative"
    assert ab["head_hash"] == rev_a["head_hash"]
    assert ab["revoke_equivocated"] is True and ab["revoke_reason"] == "equivocated-revoke" and ab["successor_id"] is None
    assert merge_microlog_states(ab, rev_c) == merge_microlog_states(rev_a, merge_microlog_states(rev_b, rev_c))
    assert merge_microlog_states(ab, ab) == ab
    assert merge_microlog_states(rev_a, rev_a) == rev_a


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
    from verify_relay_registry import load_witness_pubkeys
    witness_pubs, quorum = load_witness_pubkeys(ROOT / "registry")
    seed = load_seed(None)
    pub32 = ed25519_pubkey_from_seed(seed)
    with tempfile.TemporaryDirectory() as tmp_s:
        tmp_www = Path(tmp_s) / "www"
        build_site(tmp_www)
        assert verify_signed_file(tmp_www / ".well-known" / "relays.json", pub32, b"fatext-v4-relays-registry\n")
        assert verify_signed_file(tmp_www / ".well-known" / "relays-chain.json", pub32, b"fatext-v4-relays-chain\n")
        chain_doc = json.loads((tmp_www / ".well-known" / "relays-chain.json").read_text(encoding="utf-8"))
        head_ent = verify_transparency_chain_entries(chain_doc["entries"], pub32, witness_pubs=witness_pubs, quorum=quorum)
        rel_doc = json.loads((tmp_www / ".well-known" / "relays.json").read_text(encoding="utf-8"))
        assert rel_doc["registry_hash"] == BUILTIN_REGISTRY_HASH
        assert rel_doc["registry_hash"] == head_ent["registry_hash"]
        assert rel_doc["prev_registry_hash"] == head_ent["prev_registry_hash"]

        # 5. Broken prev_registry_hash link must fail transparency chain verification
        broken_entries = copy.deepcopy(chain_doc["entries"])
        broken_entries[5]["prev_registry_hash"] = "f" * 64
        try:
            verify_transparency_chain_entries(broken_entries, pub32, witness_pubs=witness_pubs, quorum=quorum)
            raise AssertionError("accepted broken prev_registry_hash chain")
        except ValueError:
            pass

        # 6. Split-view equivocation at pinned epoch must raise ERR_REGISTRY_EQUIVOCATION
        try:
            verify_transparency_chain_entries(chain_doc["entries"], pub32, pinned_epoch=12, pinned_hash="a" * 64, witness_pubs=witness_pubs, quorum=quorum)
            raise AssertionError("accepted split-view equivocated chain")
        except ValueError as exc:
            assert "ERR_REGISTRY_EQUIVOCATION" in str(exc)

        # 7. Missing witness quorum (< 2 valid independent cosigs) must raise ERR_WITNESS_QUORUM
        under_quorum = copy.deepcopy(chain_doc["entries"])
        under_quorum[-1]["witness_cosigs"] = under_quorum[-1]["witness_cosigs"][:1]
        try:
            verify_transparency_chain_entries(under_quorum, pub32, witness_pubs=witness_pubs, quorum=quorum)
            raise AssertionError("accepted under-quorum witness_cosigs")
        except ValueError as exc:
            assert "ERR_WITNESS_QUORUM" in str(exc)
        assert verify_signed_file(tmp_www / "dl" / "SHA256SUMS", pub32, b"fatext-v4-release-sums\n")

        rj = tmp_www / ".well-known" / "relays.json"
        rj.write_bytes(rj.read_bytes() + b" ")
        assert not verify_signed_file(rj, pub32, b"fatext-v4-relays-registry\n")


def check_committed_www_matches_sources(committed_www: Path, built_www: Path) -> None:
    if not committed_www.is_dir():
        raise AssertionError(f"missing committed static site directory: {committed_www}")
    committed_files = {p.relative_to(committed_www).as_posix() for p in committed_www.rglob("*") if p.is_file()}
    built_files = {p.relative_to(built_www).as_posix() for p in built_www.rglob("*") if p.is_file()}
    if committed_files != built_files:
        missing = sorted(built_files - committed_files)
        extra = sorted(committed_files - built_files)
        raise AssertionError(f"committed www/ file set mismatch: missing={missing}, extra={extra}")

    dev_pub32 = ed25519_pubkey_from_seed(DEFAULT_OFFICIAL_ED25519_SEED)
    dev_fp = ed25519_fingerprint(dev_pub32)
    import base64
    dev_pub_b64 = base64.b64encode(dev_pub32).decode("ascii")
    pinned = load_pinned_official_pub(ROOT / "registry")
    if pinned is not None:
        pinned_pub32, pinned_fp = pinned
        pinned_pub_b64 = base64.b64encode(pinned_pub32).decode("ascii")
    else:
        pinned_fp = dev_fp
        pinned_pub_b64 = dev_pub_b64

    for rel in sorted(built_files):
        cf = committed_www / rel
        bf = built_www / rel
        if rel in {
            ".well-known/fatext.json",
            ".well-known/relays.json",
            ".well-known/relays.json.sig",
            ".well-known/relays-chain.json",
            ".well-known/relays-chain.json.sig",
            "dl/SHA256SUMS",
            "dl/SHA256SUMS.sig",
        }:
            continue
        if rel.endswith(".html"):
            expected_html = (
                bf.read_text(encoding="utf-8")
                .replace(dev_fp, pinned_fp)
                .replace(dev_pub_b64, pinned_pub_b64)
            )
            actual_html = cf.read_text(encoding="utf-8")
            if actual_html != expected_html:
                raise AssertionError(f"committed HTML out of sync with sources: {rel}")
        else:
            if cf.read_bytes() != bf.read_bytes():
                raise AssertionError(f"committed static artifact out of sync with sources: {rel}")

    check_internal_links_and_rendered_html(committed_www)


def main() -> int:
    check_no_legacy_server_code()
    verify_all_vectors(ROOT / "vectors")

    with tempfile.TemporaryDirectory() as t1, tempfile.TemporaryDirectory() as t2:
        w1 = Path(t1) / "www"
        w2 = Path(t2) / "www"
        # Pre-seed stale files in w1 to verify atomic build_site cleans obsolete artifacts
        (w1 / "vectors").mkdir(parents=True, exist_ok=True)
        (w1 / "stale_old.html").write_text("stale", encoding="utf-8")
        (w1 / "vectors" / "stale.json").write_text("{}", encoding="utf-8")
        build_site(w1)
        assert not (w1 / "stale_old.html").exists(), "stale root file survived build_site"
        assert not (w1 / "vectors" / "stale.json").exists(), "stale vector file survived build_site"
        assert "stale.json" not in (w1 / "dl" / "SHA256SUMS").read_text(encoding="utf-8")
        build_site(w2)
        d1 = tree_digest(w1)
        d2 = tree_digest(w2)
        if d1 != d2:
            raise AssertionError("non-deterministic static site build output")
        check_internal_links_and_rendered_html(w1)
        check_committed_www_matches_sources(ROOT / "www", w1)

        # Validate all emitted JSON files parse cleanly
        for jf in sorted(w1.rglob("*.json")):
            json.loads(jf.read_text(encoding="utf-8"))

    check_production_key_and_microlog_guards()
    check_negative_registry_guards()
    print("PASS test_static_site: zero-server, deterministic build, zero-JS, rendered HTML/tables/math, production guard, microlog & negative registry guards all OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
