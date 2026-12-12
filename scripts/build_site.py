#!/usr/bin/env python3
"""Deterministic static site & signed public relay registry builder for fatext v4.0."""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import html
import json
import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from string import Template
from typing import Any

from md_render import render_markdown
from sign_static_artifacts import load_seed, sign_all
from v4_crypto_ref import DEFAULT_WITNESS_SEEDS, ed25519_fingerprint, ed25519_pubkey_from_seed, uses_dev_witness_seeds
from verify_relay_registry import (
    build_transparency_chain,
    load_and_verify_registry,
    load_witness_pubkeys,
    verify_transparency_chain_entries,
)

ROOT = Path(__file__).resolve().parents[1]

NAV_LINKS = [
    ("Specs", "/specs/"),
    ("Proofs", "/proofs/"),
    ("Public Relays", "/relays/"),
    ("Vectors", "/vectors/"),
    ("Download", "/dl/"),
]


def _extract_origin(base_html: str) -> str:
    m = re.search(r'property="og:image"\s+content="([^"]+)/static/', base_html)
    return m.group(1) if m else ""


def _render_nav(active_prefix: str) -> str:
    items: list[str] = []
    for label, href in NAV_LINKS:
        cls = ' aria-current="page"' if active_prefix and href.startswith(active_prefix) else ""
        items.append(f'<a href="{href}"{cls}>{html.escape(label)}</a>')
    return "".join(items)


def _wrap_base(
    base_tpl: Template,
    *,
    site_origin: str,
    title: str,
    description: str,
    canonical_path: str,
    active_nav: str,
    official_fp: str,
    content: str,
) -> str:
    return base_tpl.substitute(
        title=html.escape(title),
        description=html.escape(description),
        canonical=f"{site_origin}{canonical_path}",
        nav_items=_render_nav(active_nav),
        official_fp=html.escape(official_fp),
        content=content,
    )


def _format_utc(ts: int) -> str:
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _render_doc_group(
    src_dir: Path,
    out_dir: Path,
    section: str,
    title_suffix: str,
    base_tpl: Template,
    doc_tpl: Template,
    site_origin: str,
    official_fp: str,
    combined_header: str,
) -> tuple[list[dict[str, str]], str, str]:
    entries: list[dict[str, str]] = []
    combined_md: list[str] = [combined_header]
    sec_href = f"/{section}/"
    for md_path in sorted(src_dir.glob("*.md")):
        slug = md_path.stem
        raw_md = md_path.read_text(encoding="utf-8")
        combined_md.append(raw_md.strip() + "\n")
        title, summary, body_html = render_markdown(raw_md)
        raw_href = f"/{section}/{slug}.md"
        _write_text(out_dir / section / f"{slug}.md", raw_md)
        inner = doc_tpl.substitute(
            section_href=sec_href,
            section_title=section,
            slug=html.escape(slug),
            body_html=body_html,
            raw_md_href=raw_href,
        )
        page_html = _wrap_base(
            base_tpl,
            site_origin=site_origin,
            title=f"{title} — {title_suffix}",
            description=summary,
            canonical_path=f"/{section}/{slug}/",
            active_nav=sec_href,
            official_fp=official_fp,
            content=inner,
        )
        _write_text(out_dir / section / slug / "index.html", page_html)
        entries.append({"slug": slug, "title": title, "summary": summary, "href": f"/{section}/{slug}/", "raw": raw_href})

    list_html = "\n".join(
        f'<li><a href="{e["href"]}"><strong>{html.escape(e["title"])}</strong></a>'
        f'<div class="muted">{html.escape(e["summary"])} · <a href="{e["raw"]}">raw .md</a></div></li>'
        for e in entries
    )
    return entries, list_html, "\n\n".join(combined_md)


def _build_into_dir(
    out_dir: Path,
    *,
    root_dir: Path,
    cli_version: str,
    registry_epoch: int,
    generated_at: int,
    production: bool,
    seed_file: Path | None,
    witness_cosigs_file: Path | None,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    static_dir = out_dir / "static"
    static_dir.mkdir(parents=True, exist_ok=True)
    for asset in sorted((root_dir / "assets").iterdir()):
        if asset.is_file():
            (static_dir / asset.name).write_bytes(asset.read_bytes())

    tpl_dir = root_dir / "templates"
    base_raw = (tpl_dir / "base.html").read_text(encoding="utf-8")
    site_origin = _extract_origin(base_raw)
    base_tpl = Template(base_raw)
    home_tpl = Template((tpl_dir / "home.html").read_text(encoding="utf-8"))
    doc_tpl = Template((tpl_dir / "doc_page.html").read_text(encoding="utf-8"))
    list_tpl = Template((tpl_dir / "index_list.html").read_text(encoding="utf-8"))
    relays_tpl = Template((tpl_dir / "relays.html").read_text(encoding="utf-8"))
    dl_tpl = Template((tpl_dir / "download.html").read_text(encoding="utf-8"))

    registry_dir = root_dir / "registry"
    if registry_epoch <= 0:
        hist_doc = json.loads((registry_dir / "chain_history.json").read_text(encoding="utf-8"))
        registry_epoch = len(hist_doc.get("historical_epochs", [])) + 1
    if generated_at <= 0:
        generated_at = int(time.time())

    seed = load_seed(seed_file, production=production)
    witness_pubs, quorum = load_witness_pubkeys(registry_dir)
    precollected: dict[str, list[dict[str, Any]]] | None = None
    if witness_cosigs_file is not None:
        precollected = json.loads(witness_cosigs_file.read_text(encoding="utf-8")).get("entries", {})
    elif not production and (registry_dir / "witness_cosigs.json").is_file():
        precollected = json.loads((registry_dir / "witness_cosigs.json").read_text(encoding="utf-8")).get("entries", {})
    if production and precollected is None and uses_dev_witness_seeds(DEFAULT_WITNESS_SEEDS):
        raise ValueError("ERR_PRODUCTION_DEV_WITNESS: production build requires --witness-cosigs-file instead of dev witness seeds")

    relays, revoked = load_and_verify_registry(registry_dir, now_ts=generated_at, min_pow_bits=22)
    pub32 = ed25519_pubkey_from_seed(seed)
    official_fp = ed25519_fingerprint(pub32)
    official_pub_b64 = base64.b64encode(pub32).decode("ascii")

    spec_entries, spec_list_html, protocol_md_text = _render_doc_group(
        root_dir / "specs", out_dir, "specs", "fatext v4.2 Spec",
        base_tpl, doc_tpl, site_origin, official_fp,
        "# fatext v4.1 — Combined Wire Protocol & Homeserver Specification\n",
    )
    _write_text(
        out_dir / "specs" / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title="Wire Specifications — fatext v4.2",
            description="Clean-slate fatext v4.2 wire and federated Homeserver specifications.",
            canonical_path="/specs/", active_nav="/specs/", official_fp=official_fp,
            content=list_tpl.substitute(
                crumb="specs", heading="Wire Specifications (fatext v4.2)",
                subtitle="Normative clean-slate wire formats, federated Human + AI Agent Homeserver protocols, and state convergence rules.",
                items=spec_list_html,
            ),
        ),
    )

    proof_entries, proof_list_html, combined_proofs_text = _render_doc_group(
        root_dir / "proofs", out_dir, "proofs", "fatext v4.2 Proof",
        base_tpl, doc_tpl, site_origin, official_fp,
        "# fatext v4.1 — Formal Security Proofs & Bounds\n",
    )
    _write_text(
        out_dir / "proofs" / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title="Formal Security Proofs — fatext v4.2",
            description="Formal cryptographic reductions and probabilistic bounds for fatext v4.2.",
            canonical_path="/proofs/", active_nav="/proofs/", official_fp=official_fp,
            content=list_tpl.substitute(
                crumb="proofs", heading="Formal Security Reductions & Bounds",
                subtitle="Threat model, Sybil bounds, ristretto255 Scoped bLSAG, hybrid KEM, witness/subnet Eclipse bounds, commutative CRDT, pairwise blinded mailboxes, and serialized PQ-TreeKEM.",
                items=proof_list_html,
            ),
        ),
    )

    policy_md = (root_dir / "registry" / "policy.md").read_text(encoding="utf-8")
    _write_text(out_dir / "registry" / "policy.md", policy_md)
    p_title, p_sum, p_body = render_markdown(policy_md)
    _write_text(
        out_dir / "registry" / "policy" / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title=f"{p_title} — fatext v4.2", description=p_sum,
            canonical_path="/registry/policy/", active_nav="/relays/", official_fp=official_fp,
            content=doc_tpl.substitute(
                section_href="/relays/", section_title="relays", slug="policy",
                body_html=p_body, raw_md_href="/registry/policy.md",
            ),
        ),
    )

    vec_items: list[str] = []
    for vec_path in sorted((root_dir / "vectors").glob("*.json")):
        raw_json = vec_path.read_text(encoding="utf-8")
        desc = json.loads(raw_json).get("description", "Deterministic cryptographic test vectors.")
        _write_text(out_dir / "vectors" / vec_path.name, raw_json)
        vec_items.append(
            f'<li><a href="/vectors/{vec_path.name}"><strong><code>{html.escape(vec_path.name)}</code></strong></a>'
            f'<div class="muted">{html.escape(desc)}</div></li>'
        )
    _write_text(
        out_dir / "vectors" / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title="Deterministic Test Vectors — fatext v4.2",
            description="Cross-language JSON test vectors for fatext v4.2.",
            canonical_path="/vectors/", active_nav="/vectors/", official_fp=official_fp,
            content=list_tpl.substitute(
                crumb="vectors", heading="Deterministic JSON Test Vectors",
                subtitle="Byte-exact reference vectors verified identically by Xu stdlib and pure-Python v4_crypto_ref.",
                items="\n".join(vec_items),
            ),
        ),
    )
    chain_entries = build_transparency_chain(
        registry_dir,
        relays,
        revoked,
        registry_epoch,
        generated_at,
        seed,
        witness_seeds=None if production else DEFAULT_WITNESS_SEEDS,
        precollected_cosigs=precollected,
        production=production,
    )
    chain_head = verify_transparency_chain_entries(chain_entries, pub32, witness_pubs=witness_pubs, quorum=quorum)
    chain_doc: dict[str, Any] = {
        "v": 4,
        "head_epoch": registry_epoch,
        "head_registry_hash": chain_head["registry_hash"],
        "official_ed25519_pub": official_pub_b64,
        "official_release_key_fp": official_fp,
        "witness_quorum": quorum,
        "entries": chain_entries,
    }
    _write_text(
        out_dir / ".well-known" / "relays-chain.json",
        json.dumps(chain_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
    )

    relays_doc: dict[str, Any] = {
        "v": 4,
        "registry_epoch": registry_epoch,
        "prev_registry_hash": chain_head["prev_registry_hash"],
        "state_hash": chain_head["state_hash"],
        "op_summary": chain_head["op_summary"],
        "registry_hash": chain_head["registry_hash"],
        "entry_sig": chain_head["entry_sig"],
        "witness_quorum": quorum,
        "witness_cosigs": chain_head["witness_cosigs"],
        "generated_at": generated_at,
        "expires_at": generated_at + 2592000,
        "official_release_key_fp": official_fp,
        "official_ed25519_pub": official_pub_b64,
        "relays": relays,
        "revoked_relays": revoked,
    }
    _write_text(
        out_dir / ".well-known" / "relays.json",
        json.dumps(relays_doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
    )

    fatext_wk: dict[str, Any] = {
        "v": 4,
        "protocol": "fatext-v4.2",
        "mode": "static-spec-and-signed-relay-registry",
        "homeserver_federation": True,
        "latest_cli_version": cli_version,
        "official_release_key_fp": official_fp,
        "official_ed25519_pub": official_pub_b64,
        "relays_url": f"{site_origin}/.well-known/relays.json",
        "relays_sig_url": f"{site_origin}/.well-known/relays.json.sig",
        "relays_chain_url": f"{site_origin}/.well-known/relays-chain.json",
        "relays_chain_sig_url": f"{site_origin}/.well-known/relays-chain.json.sig",
        "sha256sums_url": f"{site_origin}/dl/SHA256SUMS",
        "sha256sums_sig_url": f"{site_origin}/dl/SHA256SUMS.sig",
        "protocol_md_url": f"{site_origin}/protocol.md",
        "llms_url": f"{site_origin}/llms.txt",
        "llms_full_url": f"{site_origin}/llms-full.txt",
    }
    _write_text(
        out_dir / ".well-known" / "fatext.json",
        json.dumps(fatext_wk, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
    )

    relay_rows: list[str] = []
    for r in relays:
        rid = html.escape(r["relay_id"])
        tier = html.escape(r["tier"])
        region = html.escape(r["region"])
        op_name = html.escape(r["operator"]["name"])
        op_contact = html.escape(r["operator"]["contact"])
        wss = html.escape(r["endpoints"].get("wss", "-"))
        udp = html.escape(r["endpoints"].get("udp", "-"))
        caps = ", ".join(f"<code>{html.escape(c)}</code>" for c in r["capabilities"])
        relay_rows.append(
            f"<tr>"
            f"<td><code>{rid}</code><div class=\"muted\">tier: <strong>{tier}</strong></div></td>"
            f"<td><strong>{region}</strong><div class=\"muted\"><a href=\"{op_contact}\">{op_name}</a></div></td>"
            f"<td><div>WSS: <code>{wss}</code></div><div>UDP: <code>{udp}</code></div><div class=\"muted\">{caps}</div></td>"
            f"</tr>"
        )

    revoked_rows: list[str] = []
    for rv in revoked:
        revoked_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(rv['relay_id'])}</code></td>"
            f"<td>{html.escape(_format_utc(int(rv['revoked_at'])))}</td>"
            f"<td><code>{html.escape(rv['reason'])}</code></td>"
            f"</tr>"
        )

    _write_text(
        out_dir / "relays" / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title="Signed Public Relay Registry — fatext v4.2",
            description="Cold-key-cosigned public seed & community relays for fatext v4.2.",
            canonical_path="/relays/", active_nav="/relays/", official_fp=official_fp,
            content=relays_tpl.substitute(
                registry_epoch=str(registry_epoch),
                relay_count=str(len(relays)),
                revoked_count=str(len(revoked)),
                official_fp=html.escape(official_fp),
                registry_hash=html.escape(chain_head["registry_hash"]),
                prev_registry_hash=html.escape(chain_head["prev_registry_hash"]),
                relay_rows="\n".join(relay_rows),
                revoked_rows="\n".join(revoked_rows),
            ),
        ),
    )

    _write_text(
        out_dir / "dl" / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title=f"Downloads & Release Verification (v{cli_version}) — fatext v4.2",
            description="Verify Ed25519-signed fatext-cli single-binary Peer + Seed releases.",
            canonical_path="/dl/", active_nav="/dl/", official_fp=official_fp,
            content=dl_tpl.safe_substitute(
                cli_version=html.escape(cli_version),
                official_fp=html.escape(official_fp),
                official_pub_b64=html.escape(official_pub_b64),
            ),
        ),
    )

    _write_text(
        out_dir / "index.html",
        _wrap_base(
            base_tpl, site_origin=site_origin,
            title="fatext v4.2 — Federated Human + AI Agent Social & Post-Quantum Mesh",
            description="Pure static protocol specification, formal security proofs, and Ed25519-signed trust anchor for fatext v4.2.",
            canonical_path="/", active_nav="", official_fp=official_fp,
            content=home_tpl.safe_substitute(
                registry_epoch=str(registry_epoch),
                relay_count=str(len(relays)),
                official_fp=html.escape(official_fp),
                spec_items=spec_list_html,
                proof_items=proof_list_html,
            ),
        ),
    )

    _write_text(out_dir / "protocol.md", protocol_md_text)

    llms_lines = [
        "# fatext.com (Protocol v4.1 — Static Trust Anchor, Specs, Proofs & Signed Public Relay Registry)",
        "",
        "> Federated Human + AI Agent E2EE social protocol and autonomous peer mesh unified over RFC 9496 ristretto255 and X25519 + NIST FIPS 203 ML-KEM-768.",
        "",
        "## Machine-Readable Endpoints",
        f"- Combined Wire Spec: {site_origin}/protocol.md",
        f"- Full Spec + Proofs Bundle: {site_origin}/llms-full.txt",
        f"- Signed Public Relay Registry: {site_origin}/.well-known/relays.json",
        f"- Registry Ed25519 Signature: {site_origin}/.well-known/relays.json.sig",
        f"- Relay Transparency Chain: {site_origin}/.well-known/relays-chain.json",
        f"- Relay Chain Ed25519 Signature: {site_origin}/.well-known/relays-chain.json.sig",
        f"- Discovery Metadata: {site_origin}/.well-known/fatext.json",
        f"- Deterministic Test Vectors: {site_origin}/vectors/",
        f"- Signed Static Checksums: {site_origin}/dl/SHA256SUMS",
        f"- Checksums Ed25519 Signature: {site_origin}/dl/SHA256SUMS.sig",
        "",
        "## Specifications",
        *[f"- [{e['title']}]({site_origin}{e['raw']}): {e['summary']}" for e in spec_entries],
        "",
        "## Security Proofs",
        *[f"- [{e['title']}]({site_origin}{e['raw']}): {e['summary']}" for e in proof_entries],
        "",
    ]
    _write_text(out_dir / "llms.txt", "\n".join(llms_lines))
    _write_text(out_dir / "llms-full.txt", protocol_md_text + "\n\n" + combined_proofs_text + "\n\n" + policy_md)
    _write_text(out_dir / "robots.txt", f"User-agent: *\nAllow: /\nSitemap: {site_origin}/sitemap.xml\n")

    sm_ns = "http" + "://www.sitemaps.org/schemas/sitemap/0.9"
    sitemap_paths = ["/", "/specs/", *[e["href"] for e in spec_entries], "/proofs/", *[e["href"] for e in proof_entries], "/relays/", "/registry/policy/", "/vectors/", "/dl/"]
    sitemap_xml = ['<?xml version="1.0" encoding="UTF-8"?>', f'<urlset xmlns="{sm_ns}">', *[f"  <url><loc>{site_origin}{p}</loc></url>" for p in sitemap_paths], "</urlset>", ""]
    _write_text(out_dir / "sitemap.xml", "\n".join(sitemap_xml))

    tracked_for_sums = [
        out_dir / "protocol.md",
        out_dir / "llms.txt",
        out_dir / "llms-full.txt",
        out_dir / ".well-known" / "fatext.json",
        out_dir / ".well-known" / "relays.json",
        out_dir / ".well-known" / "relays-chain.json",
        *sorted((out_dir / "vectors").glob("*.json")),
    ]
    sum_lines = [f"{hashlib.sha256(tf.read_bytes()).hexdigest()}  {tf.relative_to(out_dir).as_posix()}" for tf in tracked_for_sums]
    _write_text(out_dir / "dl" / "SHA256SUMS", "\n".join(sum_lines) + "\n")
    sign_all(out_dir, seed)


def build_site(
    out_dir: Path,
    *,
    root_dir: Path = ROOT,
    cli_version: str = "2.3.0",
    registry_epoch: int = 0,
    generated_at: int = 1796003600,
    production: bool = False,
    seed_file: Path | None = None,
    witness_cosigs_file: Path | None = None,
) -> None:
    out_dir = out_dir.resolve()
    out_dir.parent.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=f".{out_dir.name}-staging-", dir=out_dir.parent))
    try:
        _build_into_dir(
            staging,
            root_dir=root_dir,
            cli_version=cli_version,
            registry_epoch=registry_epoch,
            generated_at=generated_at,
            production=production,
            seed_file=seed_file,
            witness_cosigs_file=witness_cosigs_file,
        )
        if out_dir.exists():
            shutil.rmtree(out_dir)
        staging.rename(out_dir)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=ROOT / "www")
    ap.add_argument("--cli-version", default="2.3.0")
    ap.add_argument("--registry-epoch", type=int, default=0, help="Registry head epoch (<=0 derives from chain_history.json)")
    ap.add_argument("--generated-at", type=int, default=1796003600, help="Generated timestamp (<=0 uses wall clock)")
    ap.add_argument("--seed-file", type=Path, default=None)
    ap.add_argument("--witness-cosigs-file", type=Path, default=None)
    ap.add_argument("--production", action="store_true")
    args = ap.parse_args()
    production = args.production or os.environ.get("FATEXT_PRODUCTION", "").strip().lower() in ("1", "true", "yes")
    try:
        build_site(
            args.out,
            cli_version=args.cli_version,
            registry_epoch=args.registry_epoch,
            generated_at=args.generated_at,
            production=production,
            seed_file=args.seed_file,
            witness_cosigs_file=args.witness_cosigs_file,
        )
    except Exception as exc:
        print(f"FAIL static site build: {exc}", file=sys.stderr)
        return 1
    print(f"OK built deterministic static site into {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())




