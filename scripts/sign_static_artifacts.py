#!/usr/bin/env python3
"""Offline Ed25519 signing and verification for static relays.json and dl/SHA256SUMS."""
from __future__ import annotations

import argparse
import base64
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
    try:
        seed = load_seed(args.seed_file, production=production)
    except ValueError as exc:
        print(f"FAIL key load: {exc}", file=sys.stderr)
        return 1
    pub32 = ed25519_pubkey_from_seed(seed)
    fp = ed25519_fingerprint(pub32)

    if args.verify:
        r_ok = verify_signed_file(args.www / ".well-known" / "relays.json", pub32, b"fatext-v4-relays-registry\n")
        c_ok = verify_signed_file(args.www / ".well-known" / "relays-chain.json", pub32, b"fatext-v4-relays-chain\n")
        s_ok = verify_signed_file(args.www / "dl" / "SHA256SUMS", pub32, b"fatext-v4-release-sums\n")
        if not (r_ok and c_ok and s_ok):
            print(f"FAIL static signature check: relays={r_ok}, chain={c_ok}, sums={s_ok}", file=sys.stderr)
            return 1
        print(f"OK static signatures verified ({fp})")
        return 0

    _, fp = sign_all(args.www, seed)
    print(f"OK signed static artifacts with {fp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
