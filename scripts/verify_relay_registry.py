#!/usr/bin/env python3
"""Verify all operator relay manifests, revoked.json, and the static transparency hash chain."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

from sign_static_artifacts import load_seed
from v4_crypto_ref import (
    DEFAULT_WITNESS_QUORUM,
    DEFAULT_WITNESS_SEEDS,
    IDENTITY,
    check_mlkem768_ek,
    derive_agent_id,
    ed25519_fingerprint,
    ed25519_pubkey_from_seed,
    ed25519_sign,
    ed25519_verify,
    genesis_pow_digest,
    jcs_bytes,
    leading_zero_bits,
    ristretto_decode,
    ristretto_equal,
    uses_dev_witness_seeds,
    verify_schnorr,
)

ROOT = Path(__file__).resolve().parents[1]
VALID_TIERS = {"seed", "community"}
VALID_CAPS = {"bootstrap", "dropbox", "ws_relay", "topic_gossip"}
GENESIS_PREV_HASH = "0" * 64
LOWER_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def default_witness_pubkeys() -> dict[str, bytes]:
    return {wid: ed25519_pubkey_from_seed(seed) for wid, seed in sorted(DEFAULT_WITNESS_SEEDS.items())}


def sign_witness_cosig(seed32: bytes, epoch: int, registry_hash: str) -> str:
    msg = f"fatext-v4-witness-cosig\n{epoch}\n{registry_hash}".encode("ascii")
    return base64.b64encode(ed25519_sign(seed32, msg)).decode("ascii")


def build_witness_cosigs(
    epoch: int,
    registry_hash: str,
    witness_seeds: dict[str, bytes] | None = None,
    *,
    allow_dev_fallback: bool = True,
) -> list[dict[str, str]]:
    if witness_seeds is None:
        if not allow_dev_fallback:
            raise ValueError(f"ERR_PRODUCTION_DEV_WITNESS: missing precollected witness_cosigs for epoch {epoch}")
        seeds = DEFAULT_WITNESS_SEEDS
    else:
        if not allow_dev_fallback and uses_dev_witness_seeds(witness_seeds):
            raise ValueError("ERR_PRODUCTION_DEV_WITNESS: refusing dev witness seeds in production mode")
        seeds = witness_seeds
    out: list[dict[str, str]] = []
    for wid in sorted(seeds.keys()):
        out.append({
            "cosig": sign_witness_cosig(seeds[wid], epoch, registry_hash),
            "witness_id": wid,
        })
    return out


def verify_witness_cosigs(
    epoch: int,
    registry_hash: str,
    cosigs: list[dict[str, Any]],
    witness_pubs: dict[str, bytes] | None = None,
    quorum: int = DEFAULT_WITNESS_QUORUM,
) -> int:
    pubs = witness_pubs if witness_pubs is not None else default_witness_pubkeys()
    if not isinstance(cosigs, list):
        raise ValueError("ERR_WITNESS_QUORUM: witness_cosigs must be a list")
    msg = f"fatext-v4-witness-cosig\n{epoch}\n{registry_hash}".encode("ascii")
    seen_valid: set[str] = set()
    for item in cosigs:
        if not isinstance(item, dict):
            continue
        wid = str(item.get("witness_id", ""))
        cs_b64 = str(item.get("cosig", "")).strip()
        if wid not in pubs or wid in seen_valid or not cs_b64:
            continue
        try:
            sig = base64.b64decode(cs_b64, validate=True)
        except Exception:
            continue
        if ed25519_verify(pubs[wid], msg, sig):
            seen_valid.add(wid)
    if len(seen_valid) < quorum:
        raise ValueError(f"ERR_WITNESS_QUORUM: valid witness cosigs {len(seen_valid)} < quorum {quorum} at epoch {epoch}")
    return len(seen_valid)


def compute_registry_state_hash(relays: list[dict[str, Any]], revoked: list[dict[str, Any]]) -> str:
    active_bindings: list[str] = []
    for r in relays:
        rid = r["relay_id"]
        mlog = r["microlog"]
        cur_pk = mlog[-1]["pk_id"]
        active_bindings.append(f"{rid}:{cur_pk}")
    active_bindings.sort()
    rev_ids = sorted({(rv["relay_id"] if isinstance(rv, dict) else str(rv)) for rv in revoked})
    pre = "fatext-v4-registry-state\n" + ",".join(active_bindings) + "\n" + ",".join(rev_ids)
    return hashlib.sha3_256(pre.encode("utf-8")).hexdigest()


def compute_registry_link_hash(
    epoch: int,
    prev_registry_hash: str,
    state_hash: str,
    op_summary: str,
    generated_at: int,
) -> str:
    pre = (
        f"fatext-v4-registry-link\n{epoch}\n{prev_registry_hash}\n"
        f"{state_hash}\n{op_summary}\n{generated_at}"
    )
    return hashlib.sha3_256(pre.encode("utf-8")).hexdigest()


def sign_registry_entry_hash(seed32: bytes, registry_hash: str) -> str:
    sig = ed25519_sign(seed32, b"fatext-v4-registry-entry\n" + registry_hash.encode("ascii"))
    return base64.b64encode(sig).decode("ascii")


def verify_registry_entry_sig(pub32: bytes, registry_hash: str, entry_sig_b64: str) -> bool:
    try:
        if len(registry_hash) != 64:
            return False
        bytes.fromhex(registry_hash)
        sig = base64.b64decode(entry_sig_b64.strip(), validate=True)
    except Exception:
        return False
    return ed25519_verify(pub32, b"fatext-v4-registry-entry\n" + registry_hash.encode("ascii"), sig)


def load_witness_pubkeys(registry_dir: Path) -> tuple[dict[str, bytes], int]:
    w_path = registry_dir / "witnesses.json"
    if not w_path.is_file():
        return default_witness_pubkeys(), DEFAULT_WITNESS_QUORUM
    w_doc = json.loads(w_path.read_text(encoding="utf-8"))
    quorum = int(w_doc.get("quorum", DEFAULT_WITNESS_QUORUM))
    pubs: dict[str, bytes] = {}
    for entry in w_doc.get("witnesses", []):
        wid = str(entry["witness_id"])
        pub32 = base64.b64decode(entry["ed25519_pub"], validate=True)
        if len(pub32) != 32:
            raise ValueError(f"witness {wid} ed25519_pub must be 32 bytes")
        if ed25519_fingerprint(pub32) != entry["key_fp"]:
            raise ValueError(f"witness {wid} key_fp mismatch")
        pubs[wid] = pub32
    if len(pubs) < quorum:
        raise ValueError(f"witnesses.json defines {len(pubs)} witnesses < quorum {quorum}")
    return pubs, quorum


def build_transparency_chain(
    registry_dir: Path,
    relays: list[dict[str, Any]],
    revoked: list[dict[str, Any]],
    head_epoch: int,
    head_generated_at: int,
    seed32: bytes,
    witness_seeds: dict[str, bytes] | None = None,
    precollected_cosigs: dict[str, list[dict[str, Any]]] | None = None,
    *,
    production: bool = False,
) -> list[dict[str, Any]]:
    hist_path = registry_dir / "chain_history.json"
    hist_doc = json.loads(hist_path.read_text(encoding="utf-8"))
    hist_list = hist_doc.get("historical_epochs", [])
    head_op = hist_doc.get("head_op_summary", "checkpoint")
    if head_epoch <= 0:
        head_epoch = len(hist_list) + 1
    if len(hist_list) != head_epoch - 1:
        raise ValueError(f"chain_history.json has {len(hist_list)} entries, expected {head_epoch - 1}")

    entries: list[dict[str, Any]] = []
    prev_h = GENESIS_PREV_HASH
    for idx, item in enumerate(hist_list, 1):
        ep = int(item["epoch"])
        if ep != idx:
            raise ValueError(f"historical epoch gap at {idx}: got {ep}")
        gen_at = int(item["generated_at"])
        st_h = str(item["state_hash"])
        op_s = str(item["op_summary"])
        reg_h = compute_registry_link_hash(ep, prev_h, st_h, op_s, gen_at)
        esig = sign_registry_entry_hash(seed32, reg_h)
        if precollected_cosigs is not None and str(ep) in precollected_cosigs:
            w_cosigs = precollected_cosigs[str(ep)]
        elif "witness_cosigs" in item:
            w_cosigs = item["witness_cosigs"]
        else:
            w_cosigs = build_witness_cosigs(ep, reg_h, witness_seeds, allow_dev_fallback=not production)
        entries.append({
            "entry_sig": esig,
            "epoch": ep,
            "generated_at": gen_at,
            "op_summary": op_s,
            "prev_registry_hash": prev_h,
            "registry_hash": reg_h,
            "state_hash": st_h,
            "witness_cosigs": w_cosigs,
        })
        prev_h = reg_h

    head_state_h = compute_registry_state_hash(relays, revoked)
    head_reg_h = compute_registry_link_hash(head_epoch, prev_h, head_state_h, head_op, head_generated_at)
    head_esig = sign_registry_entry_hash(seed32, head_reg_h)
    if precollected_cosigs is not None and str(head_epoch) in precollected_cosigs:
        head_w_cosigs = precollected_cosigs[str(head_epoch)]
    else:
        head_w_cosigs = build_witness_cosigs(head_epoch, head_reg_h, witness_seeds, allow_dev_fallback=not production)
    entries.append({
        "entry_sig": head_esig,
        "epoch": head_epoch,
        "generated_at": head_generated_at,
        "op_summary": head_op,
        "prev_registry_hash": prev_h,
        "registry_hash": head_reg_h,
        "state_hash": head_state_h,
        "witness_cosigs": head_w_cosigs,
    })
    return entries


def verify_transparency_chain_entries(
    entries: list[dict[str, Any]],
    pub32: bytes,
    pinned_epoch: int = 0,
    pinned_hash: str = "",
    witness_pubs: dict[str, bytes] | None = None,
    quorum: int = DEFAULT_WITNESS_QUORUM,
) -> dict[str, Any]:
    if not isinstance(entries, list) or not entries:
        raise ValueError("relays-chain entries must be non-empty")
    prev_h = GENESIS_PREV_HASH
    last_ts = 0
    saw_pin = (pinned_epoch <= 0 or not pinned_hash)
    for idx, ent in enumerate(entries, 1):
        ep = int(ent.get("epoch", -1))
        if ep != idx:
            raise ValueError(f"non-contiguous chain epoch at index {idx}: got {ep}")
        got_prev = str(ent.get("prev_registry_hash", ""))
        if got_prev != prev_h:
            raise ValueError(f"broken prev_registry_hash at epoch {ep}: expected {prev_h}, got {got_prev}")
        gen_at = int(ent.get("generated_at", 0))
        if gen_at < last_ts:
            raise ValueError(f"non-monotonic generated_at at epoch {ep}")
        st_h = str(ent.get("state_hash", ""))
        op_s = str(ent.get("op_summary", ""))
        got_reg_h = str(ent.get("registry_hash", ""))
        exp_reg_h = compute_registry_link_hash(ep, got_prev, st_h, op_s, gen_at)
        if got_reg_h != exp_reg_h:
            raise ValueError(f"registry_hash mismatch at epoch {ep}")
        esig = str(ent.get("entry_sig", ""))
        if not verify_registry_entry_sig(pub32, got_reg_h, esig):
            raise ValueError(f"invalid Ed25519 entry_sig at epoch {ep}")
        verify_witness_cosigs(ep, got_reg_h, ent.get("witness_cosigs", []), witness_pubs=witness_pubs, quorum=quorum)
        if pinned_epoch > 0 and ep == pinned_epoch:
            if got_reg_h != pinned_hash:
                raise ValueError(f"ERR_REGISTRY_EQUIVOCATION: split-view fork at epoch {ep}")
            saw_pin = True
        prev_h = got_reg_h
        last_ts = gen_at
    if not saw_pin:
        raise ValueError(f"chain missing pinned ancestor epoch {pinned_epoch}")
    return entries[-1]


_SIG_FIELDS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "genesis": ("sig",),
    "rotate": ("sig", "sig_prev"),
    "human_commit": ("sig",),
    "recovery_commit": ("sig",),
    "recover": ("sig", "sig_recovery", "sig_prev"),
    "revoke": ("sig",),
}


def verify_microlog_state(agent_id: str, microlog: list[dict[str, Any]], min_pow_bits: int = 22) -> dict[str, Any]:
    if not isinstance(microlog, list) or not microlog:
        raise ValueError("microlog must be a non-empty list")
    active_pk = b""
    active_ek = b""
    prev_hash = ""
    expected_kv = 1
    recovery_commit = ""
    recovery_count = 0
    human_commit = ""
    revoked = False
    revoke_reason = ""
    hist_pks: list[bytes] = []
    canonical_digests: list[str] = []

    for idx, ev in enumerate(microlog):
        if revoked:
            raise ValueError("ERR_MICROLOG_REVOKED: cannot append events after revoke")
        if not isinstance(ev, dict):
            raise ValueError(f"microlog[{idx}] must be an object")
        if ev.get("seq") != idx:
            raise ValueError(f"microlog[{idx}] seq mismatch")
        if ev.get("agent_id") != agent_id:
            raise ValueError(f"microlog[{idx}] agent_id mismatch")
        ev_type = ev.get("type")
        if ev_type not in _SIG_FIELDS_BY_TYPE:
            raise ValueError(f"unsupported microlog event type: {ev_type}")
        sig_b64 = ev.get("sig", "")
        sig_raw = base64.b64decode(sig_b64, validate=True)
        strip_keys = _SIG_FIELDS_BY_TYPE[ev_type]
        unsigned = {k: v for k, v in ev.items() if k not in strip_keys}
        msg = b"fatext-v4-microlog\n" + jcs_bytes(unsigned)

        if idx == 0:
            if ev_type != "genesis":
                raise ValueError("microlog[0] must be genesis")
            if ev.get("kv") != 1:
                raise ValueError("genesis kv must be 1")
            pk_raw = base64.b64decode(ev["pk_id"], validate=True)
            ek_raw = base64.b64decode(ev["ek_kem"], validate=True)
            pt = ristretto_decode(pk_raw)
            if ristretto_equal(pt, IDENTITY):
                raise ValueError("genesis pk_id cannot be identity")
            if len(ek_raw) != 1216 or not check_mlkem768_ek(ek_raw[:1184]):
                raise ValueError("invalid 1216B hybrid ek_kem in genesis")
            created_at = int(ev["created_at"])
            pow_nonce = int(ev["pow_nonce"])
            pow_bits = int(ev.get("pow_bits", min_pow_bits))
            if pow_bits < min_pow_bits:
                raise ValueError(f"genesis pow_bits {pow_bits} < required {min_pow_bits}")
            p_dig = genesis_pow_digest(pk_raw, created_at, pow_nonce)
            if leading_zero_bits(p_dig) < pow_bits:
                raise ValueError("genesis PoW digest fails difficulty target")
            derived_id = derive_agent_id(pk_raw, created_at, pow_nonce)
            if derived_id != agent_id:
                raise ValueError(f"self-certifying ID mismatch: expected {derived_id}, got {agent_id}")
            if not verify_schnorr(pk_raw, msg, sig_raw):
                raise ValueError("invalid genesis Schnorr signature")
            active_pk = pk_raw
            active_ek = ek_raw
            hist_pks.append(pk_raw)
        elif ev_type == "rotate":
            expected_kv += 1
            if ev.get("prev_hash") != prev_hash or ev.get("kv") != expected_kv:
                raise ValueError("rotate prev_hash or kv mismatch")
            new_pk = base64.b64decode(ev["pk_id"], validate=True)
            new_ek = base64.b64decode(ev["ek_kem"], validate=True)
            pt = ristretto_decode(new_pk)
            if ristretto_equal(pt, IDENTITY):
                raise ValueError("rotated pk_id cannot be identity")
            if len(new_ek) != 1216 or not check_mlkem768_ek(new_ek[:1184]):
                raise ValueError("invalid rotated ek_kem")
            sig_prev_raw = base64.b64decode(ev.get("sig_prev", ""), validate=True)
            if not verify_schnorr(active_pk, msg, sig_prev_raw):
                raise ValueError("invalid rotate sig_prev by previous key")
            if not verify_schnorr(new_pk, msg, sig_raw):
                raise ValueError("invalid rotate sig by new key")
            active_pk = new_pk
            active_ek = new_ek
            hist_pks.append(new_pk)
        elif ev_type == "human_commit":
            if ev.get("prev_hash") != prev_hash:
                raise ValueError("human_commit prev_hash mismatch")
            comm = str(ev.get("commitment", ""))
            if not LOWER_HEX64_RE.match(comm):
                raise ValueError("human_commit commitment must be 64-char lowercase hex")
            if not verify_schnorr(active_pk, msg, sig_raw):
                raise ValueError("invalid human_commit signature")
            human_commit = comm
        elif ev_type == "recovery_commit":
            if ev.get("prev_hash") != prev_hash:
                raise ValueError("recovery_commit prev_hash mismatch")
            if recovery_commit:
                raise ValueError("ERR_MICROLOG_RECOVERY_LOCKED: hot key cannot overwrite existing recovery_commit")
            comm = str(ev.get("commitment", ""))
            if not LOWER_HEX64_RE.match(comm):
                raise ValueError("recovery_commit commitment must be 64-char lowercase hex")
            if not verify_schnorr(active_pk, msg, sig_raw):
                raise ValueError("invalid recovery_commit signature")
            recovery_commit = comm
        elif ev_type == "recover":
            if ev.get("prev_hash") != prev_hash:
                raise ValueError("recover prev_hash mismatch")
            if not recovery_commit:
                raise ValueError("ERR_MICROLOG_NO_RECOVERY: no cold recovery_commit anchored")
            pk_rec_b64 = str(ev.get("pk_recovery", ""))
            pk_rec_raw = base64.b64decode(pk_rec_b64, validate=True)
            pt_rec = ristretto_decode(pk_rec_raw)
            if ristretto_equal(pt_rec, IDENTITY):
                raise ValueError("recover pk_recovery cannot be identity")
            exp_comm = hashlib.sha3_256(
                f"fatext-v4-recovery-commit\n{agent_id}\n{pk_rec_b64}".encode("utf-8")
            ).hexdigest()
            if exp_comm != recovery_commit:
                raise ValueError("ERR_MICROLOG_RECOVERY_KEY: pk_recovery preimage mismatch")
            new_kv = int(ev.get("kv", 0))
            if new_kv <= expected_kv:
                raise ValueError("ERR_MICROLOG_KV: recover kv must strictly advance")
            next_rc = str(ev.get("next_recovery_commit", ""))
            if not LOWER_HEX64_RE.match(next_rc):
                raise ValueError("next_recovery_commit must be 64-char lowercase hex")
            new_pk = base64.b64decode(ev["pk_id"], validate=True)
            new_ek = base64.b64decode(ev["ek_kem"], validate=True)
            pt = ristretto_decode(new_pk)
            if ristretto_equal(pt, IDENTITY):
                raise ValueError("recovered pk_id cannot be identity")
            if len(new_ek) != 1216 or not check_mlkem768_ek(new_ek[:1184]):
                raise ValueError("invalid recovered ek_kem")
            sig_rec_b64 = ev.get("sig_recovery") or ev.get("sig_prev") or ""
            sig_rec_raw = base64.b64decode(sig_rec_b64, validate=True)
            if not verify_schnorr(pk_rec_raw, msg, sig_rec_raw):
                raise ValueError("invalid cold recovery signature")
            if not verify_schnorr(new_pk, msg, sig_raw):
                raise ValueError("invalid new hot key signature on recover")
            expected_kv = new_kv
            active_pk = new_pk
            active_ek = new_ek
            recovery_commit = next_rc
            recovery_count += 1
            hist_pks.append(new_pk)
        elif ev_type == "revoke":
            if ev.get("prev_hash") != prev_hash:
                raise ValueError("revoke prev_hash mismatch")
            if not any(verify_schnorr(hpk, msg, sig_raw) for hpk in hist_pks):
                raise ValueError("invalid revoke signature against historical keys")
            revoked = True
            revoke_reason = str(ev.get("reason", ""))

        prev_hash = hashlib.sha3_256(jcs_bytes(ev)).hexdigest()
        canonical_digests.append(prev_hash)

    return {
        "ok": True,
        "agent_id": agent_id,
        "kv": expected_kv,
        "active_pk": active_pk,
        "active_ek": active_ek,
        "recovery_commit": recovery_commit,
        "recovery_count": recovery_count,
        "human_commit": human_commit,
        "revoked": revoked,
        "revoke_reason": revoke_reason,
        "head_hash": prev_hash,
        "seq": len(microlog) - 1,
        "digests": canonical_digests,
        "frozen": False,
    }


def merge_microlog_states(state_a: dict[str, Any], state_b: dict[str, Any]) -> dict[str, Any]:
    """Four-law Byzantine CRDT join-semilattice merge over verified states."""
    if state_a["agent_id"] != state_b["agent_id"]:
        raise ValueError("cannot merge micrologs for different agent_id")
    # Law 1: Tombstone-Wins (commutative deterministic tie-break on double-revoke)
    if state_a["revoked"] and state_b["revoked"]:
        ha = state_a.get("head_hash", "")
        hb = state_b.get("head_hash", "")
        if ha == hb:
            chosen = dict(state_a if state_a.get("revoke_equivocated") else state_b)
            if state_a.get("revoke_equivocated") or state_b.get("revoke_equivocated"):
                chosen["revoke_equivocated"] = True
                chosen["revoke_reason"] = "equivocated-revoke"
                chosen["successor_id"] = None
            return chosen
        chosen = dict(state_a if ha < hb else state_b)
        chosen["revoke_equivocated"] = True
        chosen["revoke_reason"] = "equivocated-revoke"
        chosen["successor_id"] = None
        return chosen
    if state_a["revoked"]:
        return dict(state_a)
    if state_b["revoked"]:
        return dict(state_b)
    # Law 2: Cold-Recovery-Override
    if state_b["recovery_count"] > state_a["recovery_count"]:
        return dict(state_b)
    if state_a["recovery_count"] > state_b["recovery_count"]:
        return dict(state_a)
    # Law 3: Equivocation-Freeze
    if state_a.get("frozen") or state_b.get("frozen"):
        frozen = dict(state_a if state_a.get("frozen") else state_b)
        frozen["ok"] = False
        frozen["frozen"] = True
        frozen["err_code"] = "ERR_EQUIVOCATION_FROZEN"
        return frozen
    da, db = state_a["digests"], state_b["digests"]
    common = min(len(da), len(db))
    for i in range(common):
        if da[i] != db[i]:
            return {
                "ok": False,
                "agent_id": state_a["agent_id"],
                "recovery_count": state_a["recovery_count"],
                "revoked": False,
                "frozen": True,
                "err_code": "ERR_EQUIVOCATION_FROZEN",
                "conflict_seq": i,
            }
    # Law 4: Monotonic Valid Extension
    return dict(state_a if len(da) >= len(db) else state_b)


def merge_microlog_chains(
    agent_id: str,
    chain_a: list[dict[str, Any]],
    chain_b: list[dict[str, Any]],
    min_pow_bits: int = 22,
) -> dict[str, Any]:
    st_a = verify_microlog_state(agent_id, chain_a, min_pow_bits=min_pow_bits)
    st_b = verify_microlog_state(agent_id, chain_b, min_pow_bits=min_pow_bits)
    return merge_microlog_states(st_a, st_b)


def verify_microlog_chain(agent_id: str, microlog: list[dict[str, Any]], min_pow_bits: int = 22) -> tuple[bytes, bytes]:
    st = verify_microlog_state(agent_id, microlog, min_pow_bits=min_pow_bits)
    if st["revoked"]:
        raise ValueError("revoked identity cannot be an active public relay")
    return st["active_pk"], st["active_ek"]


def verify_manifest_dict(data: dict[str, Any], revoked_ids: set[str], now_ts: int, min_pow_bits: int = 22) -> dict[str, Any]:
    if data.get("v") != 1:
        raise ValueError("manifest version v must be 1")
    relay_id = data.get("relay_id", "")
    if not isinstance(relay_id, str) or len(relay_id) != 24 or not relay_id.startswith("ftx_"):
        raise ValueError(f"invalid relay_id format: {relay_id!r}")
    if relay_id in revoked_ids:
        raise ValueError(f"relay_id {relay_id} is listed in revoked.json")
    if data.get("tier") not in VALID_TIERS:
        raise ValueError(f"invalid tier: {data.get('tier')!r}")
    caps = data.get("capabilities", [])
    if not isinstance(caps, list) or not caps or not set(caps).issubset(VALID_CAPS):
        raise ValueError(f"invalid capabilities: {caps!r}")

    issued_at = int(data["issued_at"])
    expires_at = int(data["expires_at"])
    if expires_at <= issued_at or expires_at <= now_ts:
        raise ValueError(f"manifest expired or invalid window ({issued_at}..{expires_at}, now={now_ts})")

    limits = data.get("limits", {})
    if int(limits.get("max_dropbox_ttl_sec", 0)) > 604800 or int(limits.get("ring_quota_per_window", 0)) < 10:
        raise ValueError("manifest limits violate registry policy")

    active_pk, _ = verify_microlog_chain(relay_id, data.get("microlog", []), min_pow_bits=min_pow_bits)
    op_sig = base64.b64decode(data.get("operator_sig", ""), validate=True)
    unsigned = {k: v for k, v in data.items() if k != "operator_sig"}
    payload = b"fatext-v4-relay-manifest\n" + jcs_bytes(unsigned)
    if not verify_schnorr(active_pk, payload, op_sig):
        raise ValueError("operator_sig Schnorr verification failed")
    return data


def load_and_verify_registry(registry_dir: Path, now_ts: int = 1796003600, min_pow_bits: int = 22) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    revoked_path = registry_dir / "revoked.json"
    revoked_data = json.loads(revoked_path.read_text(encoding="utf-8"))
    revoked_list = revoked_data.get("revoked_relays", [])
    revoked_ids = {entry["relay_id"] for entry in revoked_list}

    relays_dir = registry_dir / "relays"
    verified: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    for path in sorted(relays_dir.glob("*.json")):
        raw = json.loads(path.read_text(encoding="utf-8"))
        expected_stem = raw.get("relay_id", "")
        if path.stem != expected_stem:
            raise ValueError(f"{path.name}: filename stem does not match relay_id {expected_stem!r}")
        if expected_stem in seen_ids:
            raise ValueError(f"duplicate relay_id {expected_stem}")
        verify_manifest_dict(raw, revoked_ids, now_ts=now_ts, min_pow_bits=min_pow_bits)
        seen_ids.add(expected_stem)
        verified.append(raw)

    if not verified:
        raise ValueError("no verified public relays found in registry/relays/")
    return verified, revoked_list


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--registry-dir", type=Path, default=ROOT / "registry")
    ap.add_argument("--now", type=int, default=1796003600, help="Unix timestamp for manifest expiry check (<=0 uses current wall clock)")
    ap.add_argument("--head-epoch", type=int, default=0, help="Registry head epoch (<=0 derives from chain_history.json)")
    ap.add_argument("--generated-at", type=int, default=1796003600, help="Transparency chain head generated_at (<=0 uses --now)")
    ap.add_argument("--min-pow-bits", type=int, default=22)
    ap.add_argument("--seed-file", type=Path, default=None)
    ap.add_argument("--witness-cosigs-file", type=Path, default=None)
    ap.add_argument("--production", action="store_true")
    args = ap.parse_args()

    now_ts = args.now if args.now > 0 else int(time.time())
    gen_at = args.generated_at if args.generated_at > 0 else now_ts
    production = args.production or os.environ.get("FATEXT_PRODUCTION", "").strip().lower() in ("1", "true", "yes")
    try:
        seed32 = load_seed(args.seed_file, production=production)
        witness_pubs, quorum = load_witness_pubkeys(args.registry_dir)
        precollected: dict[str, list[dict[str, Any]]] | None = None
        if args.witness_cosigs_file is not None:
            precollected = json.loads(args.witness_cosigs_file.read_text(encoding="utf-8")).get("entries", {})
        elif not production and (args.registry_dir / "witness_cosigs.json").is_file():
            precollected = json.loads((args.registry_dir / "witness_cosigs.json").read_text(encoding="utf-8")).get("entries", {})
        if production and precollected is None and uses_dev_witness_seeds(DEFAULT_WITNESS_SEEDS):
            raise ValueError("ERR_PRODUCTION_DEV_WITNESS: production mode requires --witness-cosigs-file instead of dev witness seeds")

        relays, revoked = load_and_verify_registry(args.registry_dir, now_ts=now_ts, min_pow_bits=args.min_pow_bits)
        pub32 = ed25519_pubkey_from_seed(seed32)
        chain = build_transparency_chain(
            args.registry_dir,
            relays,
            revoked,
            args.head_epoch,
            gen_at,
            seed32,
            witness_seeds=None if production else DEFAULT_WITNESS_SEEDS,
            precollected_cosigs=precollected,
            production=production,
        )
        head = verify_transparency_chain_entries(chain, pub32, witness_pubs=witness_pubs, quorum=quorum)
    except Exception as exc:
        print(f"FAIL relay registry: {exc}", file=sys.stderr)
        return 1
    print(f"OK relay registry: {len(relays)} active verified, {len(revoked)} revoked, chain head epoch={head['epoch']} hash={head['registry_hash'][:16]}...")
    return 0


if __name__ == "__main__":
    sys.exit(main())
