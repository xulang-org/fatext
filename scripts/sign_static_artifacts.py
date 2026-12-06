#!/usr/bin/env python3
"""Offline Ed25519 signing and verification for static relays.json and dl/SHA256SUMS."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from pathlib import Path

from v4_crypto_ref import (
    DEFAULT_OFFICIAL_ED25519_SEED,
    ed25519_fingerprint,
    ed25519_pubkey_from_seed,
    ed25519_sign,
    ed25519_verify,
    is_dev_official_seed,
)

ROOT = Path(__file__).resolve().parents[1]


def load_pinned_official_pub(registry_dir: Path) -> tuple[bytes, str] | None:
    key_path = registry_dir / "official_key.json"
    if not key_path.is_file():
        return None
    doc = json.loads(key_path.read_text(encoding="utf-8"))
    pub_b64 = str(doc.get("official_ed25519_pub", "")).strip()
    expected_fp = str(doc.get("official_release_key_fp", "")).strip()
    pub32 = base64.b64decode(pub_b64, validate=True)
    if len(pub32) != 32:
        raise ValueError(f"{key_path} official_ed25519_pub must decode to 32 bytes")
    actual_fp = ed25519_fingerprint(pub32)
    if actual_fp != expected_fp:
        raise ValueError(f"{key_path} official_release_key_fp mismatch: {actual_fp} != {expected_fp}")
    return pub32, actual_fp


def load_seed(seed_file: Path | None = None, *, production: bool = False) -> bytes:
    env_hex = os.environ.get("FATEXT_OFFICIAL_KEY_SEED_HEX", "").strip()
    if env_hex:
        raw = bytes.fromhex(env_hex)
        if len(raw) != 32:
            raise ValueError("FATEXT_OFFICIAL_KEY_SEED_HEX must decode to 32 bytes")
        if production and is_dev_official_seed(raw):
            raise ValueError("ERR_PRODUCTION_DEV_KEY: refusing to use public repository dev seed in production mode")
        return raw
    if seed_file is not None:
        raw = bytes.fromhex(seed_file.read_text(encoding="utf-8").strip())
        if len(raw) != 32:
            raise ValueError(f"{seed_file} must contain 64 hex chars (32 bytes)")
        if production and is_dev_official_seed(raw):
            raise ValueError("ERR_PRODUCTION_DEV_KEY: refusing to use public repository dev seed in production mode")
        return raw
    if production:
        raise ValueError("ERR_PRODUCTION_DEV_KEY: refusing to use public repository dev seed in production mode")
    return DEFAULT_OFFICIAL_ED25519_SEED


def sign_file(target: Path, seed32: bytes, domain_prefix: bytes) -> Path:
    data = target.read_bytes()
    sig = ed25519_sign(seed32, domain_prefix + data)
    sig_path = Path(str(target) + ".sig")
    sig_path.write_text(base64.b64encode(sig).decode("ascii") + "\n", encoding="utf-8")
    return sig_path


def verify_signed_file(target: Path, pub32: bytes, domain_prefix: bytes) -> bool:
    sig_path = Path(str(target) + ".sig")
    if not target.is_file() or not sig_path.is_file():
        return False
    try:
        sig = base64.b64decode(sig_path.read_text(encoding="utf-8").strip(), validate=True)
    except Exception:
        return False
    return ed25519_verify(pub32, domain_prefix + target.read_bytes(), sig)


def sign_all(www_dir: Path, seed32: bytes) -> tuple[bytes, str]:
    pub32 = ed25519_pubkey_from_seed(seed32)
    fp = ed25519_fingerprint(pub32)
    relays_json = www_dir / ".well-known" / "relays.json"
    chain_json = www_dir / ".well-known" / "relays-chain.json"
    sums_file = www_dir / "dl" / "SHA256SUMS"
    if relays_json.is_file():
        sign_file(relays_json, seed32, b"fatext-v4-relays-registry\n")
    if chain_json.is_file():
        sign_file(chain_json, seed32, b"fatext-v4-relays-chain\n")
    if sums_file.is_file():
        sign_file(sums_file, seed32, b"fatext-v4-release-sums\n")
    return pub32, fp


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--www", type=Path, default=ROOT / "www")
    ap.add_argument("--seed-file", type=Path, default=None)
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--production", action="store_true")
    args = ap.parse_args()

    production = args.production or os.environ.get("FATEXT_PRODUCTION", "").strip().lower() in ("1", "true", "yes")
    if args.verify:
        env_hex = os.environ.get("FATEXT_OFFICIAL_KEY_SEED_HEX", "").strip()
        pinned = None
        if args.seed_file is None and not env_hex:
            pinned = load_pinned_official_pub(ROOT / "registry")
        if pinned is not None:
            pub32, fp = pinned
        else:
            try:
                seed = load_seed(args.seed_file, production=production)
            except ValueError as exc:
                print(f"FAIL key load: {exc}", file=sys.stderr)
                return 1
            pub32 = ed25519_pubkey_from_seed(seed)
            fp = ed25519_fingerprint(pub32)
        pub_b64 = base64.b64encode(pub32).decode("ascii")

        relays_path = args.www / ".well-known" / "relays.json"
        chain_path = args.www / ".well-known" / "relays-chain.json"
        fatext_path = args.www / ".well-known" / "fatext.json"
        sums_path = args.www / "dl" / "SHA256SUMS"

        r_ok = verify_signed_file(relays_path, pub32, b"fatext-v4-relays-registry\n")
        c_ok = verify_signed_file(chain_path, pub32, b"fatext-v4-relays-chain\n")
        s_ok = verify_signed_file(sums_path, pub32, b"fatext-v4-release-sums\n")
        if not (r_ok and c_ok and s_ok):
            print(f"FAIL static signature check: relays={r_ok}, chain={c_ok}, sums={s_ok}", file=sys.stderr)
            return 1

        for meta_path in (fatext_path, relays_path, chain_path):
            meta_doc = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta_doc.get("official_ed25519_pub") != pub_b64 or meta_doc.get("official_release_key_fp") != fp:
                print(f"FAIL official key metadata mismatch in {meta_path}", file=sys.stderr)
                return 1

        for line in sums_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            digest_hex, rel_path = line.split(None, 1)
            rel_path = rel_path.lstrip("*")
            target_file = args.www / rel_path
            if not target_file.is_file():
                print(f"FAIL missing file listed in SHA256SUMS: {rel_path}", file=sys.stderr)
                return 1
            actual_hex = hashlib.sha256(target_file.read_bytes()).hexdigest()
            if actual_hex != digest_hex:
                print(f"FAIL SHA256SUMS mismatch for {rel_path}: {actual_hex} != {digest_hex}", file=sys.stderr)
                return 1

        from verify_relay_registry import load_witness_pubkeys, verify_transparency_chain_entries
        witness_pubs, quorum = load_witness_pubkeys(ROOT / "registry")
        chain_doc = json.loads(chain_path.read_text(encoding="utf-8"))
        verify_transparency_chain_entries(chain_doc["entries"], pub32, witness_pubs=witness_pubs, quorum=quorum)

        print(f"OK static signatures verified ({fp})")
        return 0

    try:
        seed = load_seed(args.seed_file, production=production)
    except ValueError as exc:
        print(f"FAIL key load: {exc}", file=sys.stderr)
        return 1
    _, fp = sign_all(args.www, seed)
    print(f"OK signed static artifacts with {fp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
