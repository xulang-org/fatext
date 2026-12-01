#!/usr/bin/env python3
"""Independently verify all deterministic JSON test vectors in vectors/*.json."""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path

from v4_crypto_ref import (
    BASEPOINT,
    IDENTITY,
    L_ORDER,
    check_mlkem768_ek,
    crockford_b32_20,
    derive_agent_id,
    ed25519_fingerprint,
    ed25519_verify,
    genesis_pow_digest,
    jcs_bytes,
    leading_zero_bits,
    mlkem768_decaps,
    mlkem768_encaps_internal,
    mlkem768_keygen_internal,
    pt_add,
    pt_mul,
    ristretto_decode,
    ristretto_encode,
    ristretto_equal,
    ristretto_from_uniform_bytes,
    verify_lsag,
    verify_sag,
    verify_schnorr,
    x25519_scalar_mult,
)

ROOT = Path(__file__).resolve().parents[1]


def verify_all_vectors(vectors_dir: Path) -> None:
    # 1. Genesis PoW & Self-Certifying ID vectors
    g_data = json.loads((vectors_dir / "genesis_pow_vectors.json").read_text(encoding="utf-8"))
    assert g_data["v"] == 4 and len(g_data["vectors"]) >= 2
    for vec in g_data["vectors"]:
        pk0 = bytes.fromhex(vec["pk_id_hex"])
        cat = int(vec["created_at"])
        nonce = int(vec["pow_nonce"])
        p_dig = genesis_pow_digest(pk0, cat, nonce)
        assert p_dig.hex() == vec["pow_digest_hex"]
        assert leading_zero_bits(p_dig) >= int(vec["pow_bits"])
        assert derive_agent_id(pk0, cat, nonce) == vec["agent_id"]

    # 2. Ristretto255, Schnorr, SAG & Scoped bLSAG vectors
    r_data = json.loads((vectors_dir / "ristretto_lsag_vectors.json").read_text(encoding="utf-8"))
    assert r_data["v"] == 4
    u64 = bytes.fromhex(r_data["uniform_64_hex"])
    el = ristretto_from_uniform_bytes(u64)
    assert ristretto_encode(el).hex() == r_data["uniform_element_hex"]

    sch = r_data["schnorr"]
    sc = int.from_bytes(bytes.fromhex(sch["sk_hex"]), "little")
    pk = ristretto_encode(pt_mul(sc, BASEPOINT))
    assert pk.hex() == sch["pk_hex"]
    assert verify_schnorr(pk, bytes.fromhex(sch["msg_hex"]), bytes.fromhex(sch["sig_hex"]))

    sag = r_data["sag"]
    ring_pks = [bytes.fromhex(h) for h in sag["ring_pks_hex"]]
    sag_msg = bytes.fromhex(sag["msg_hex"])
    sag_sig = bytes.fromhex(sag["sig_hex"])
    assert verify_sag(ring_pks, sag_msg, sag_sig)
    assert not verify_sag(ring_pks, sag_msg + b"x", sag_sig)
    assert not verify_sag([ring_pks[0], ring_pks[0]], sag_msg, sag_sig[: 32 * 3])

    lsag = r_data["scoped_blsag"]
    l_ring = [bytes.fromhex(h) for h in lsag["ring_pks_hex"]]
    l_msg = bytes.fromhex(lsag["msg_hex"])
    l_sig = bytes.fromhex(lsag["sig_hex"])
    assert l_sig[:32].hex() == lsag["key_image_hex"]
    assert verify_lsag(l_ring, lsag["scope"].encode("utf-8"), l_msg, l_sig)
    assert not verify_lsag(l_ring, lsag["scope"].encode("utf-8"), l_msg + b"x", l_sig)
    assert not verify_lsag([l_ring[0], l_ring[0]], lsag["scope"].encode("utf-8"), l_msg, l_sig[: 32 * 4])
    # Cross-scope check must fail
    assert not verify_lsag(l_ring, (lsag["scope"] + ":other").encode("utf-8"), l_msg, l_sig)

    # 3. Hybrid X25519 + ML-KEM-768 vectors
    k_data = json.loads((vectors_dir / "hybrid_kem_vectors.json").read_text(encoding="utf-8"))
    assert k_data["v"] == 4
    ek = bytes.fromhex(k_data["ek_hex"])
    ct = bytes.fromhex(k_data["ct_hex"])
    assert len(ek) == 1216 and len(ct) == 1120
    assert check_mlkem768_ek(ek[:1184])
    seed_96 = bytes.fromhex(k_data["seed_96_hex"])
    m_mlkem = bytes.fromhex(k_data["m_mlkem_hex"])
    ek_ml_calc, dk_ml_calc = mlkem768_keygen_internal(seed_96[:32], seed_96[32:64])
    assert ek_ml_calc == ek[:1184]
    x_base = (9).to_bytes(32, "little")
    assert x25519_scalar_mult(seed_96[64:96], x_base) == ek[1184:1216]
    eph_seed = bytes.fromhex(k_data["eph_x25519_seed_hex"])
    assert x25519_scalar_mult(eph_seed, x_base) == ct[1088:1120]
    ss_ml_calc, ct_ml_calc = mlkem768_encaps_internal(ek_ml_calc, m_mlkem)
    assert ct_ml_calc == ct[:1088]
    ss_ml = bytes.fromhex(k_data["ss_mlkem768_hex"])
    assert ss_ml_calc == ss_ml
    assert mlkem768_decaps(dk_ml_calc, ct[:1088]) == ss_ml
    bad_ct_ml = bytearray(ct[:1088])
    bad_ct_ml[0] ^= 1
    assert mlkem768_decaps(dk_ml_calc, bytes(bad_ct_ml)) != ss_ml
    ss_x = x25519_scalar_mult(eph_seed, ek[1184:1216])
    assert ss_x.hex() == k_data["ss_x25519_hex"]
    combined = hashlib.sha3_256(
        b"xu-hybrid-kem-x25519-mlkem768-v1" + ss_ml + ss_x + ct[1088:1120] + ek[1184:1216]
    ).digest()
    assert combined.hex() == k_data["shared_key_hex"]

    # 4. Signed Public Relay Registry vector
    reg_data = json.loads((vectors_dir / "relay_registry_vectors.json").read_text(encoding="utf-8"))
    pub32 = base64.b64decode(reg_data["official_ed25519_pub_b64"], validate=True)
    assert ed25519_fingerprint(pub32) == reg_data["official_release_key_fp"]
    body = reg_data["canonical_relays_json"].encode("utf-8")
    sig = base64.b64decode(reg_data["relays_json_sig_b64"], validate=True)
    assert ed25519_verify(pub32, b"fatext-v4-relays-registry\n" + body, sig)
    #Ensure ristretto_decode works on first relay's genesis pk_id
    first_pk = base64.b64decode(reg_data["sample_relay_pk_b64"], validate=True)
    ristretto_decode(first_pk)
    from verify_relay_registry import (
        compute_registry_link_hash,
        compute_registry_state_hash,
        verify_manifest_dict,
        verify_registry_entry_sig,
        verify_witness_cosigs,
    )
    parsed_reg = json.loads(reg_data["canonical_relays_json"])
    verify_manifest_dict(parsed_reg["relays"][0], set(), now_ts=parsed_reg["generated_at"], min_pow_bits=22)
    assert compute_registry_state_hash(parsed_reg["relays"], parsed_reg["revoked_relays"]) == reg_data["state_hash"]
    assert compute_registry_link_hash(
        parsed_reg["registry_epoch"],
        parsed_reg["prev_registry_hash"],
        parsed_reg["state_hash"],
        parsed_reg["op_summary"],
        parsed_reg["generated_at"],
    ) == reg_data["registry_hash"]
    assert verify_registry_entry_sig(pub32, reg_data["registry_hash"], reg_data["entry_sig_b64"])
    assert verify_witness_cosigs(
        parsed_reg["registry_epoch"],
        parsed_reg["registry_hash"],
        parsed_reg["witness_cosigs"],
    ) >= 2

    # 5. did:plc-style 4-law Byzantine CRDT Cold Recovery vectors
    from verify_relay_registry import merge_microlog_chains, verify_microlog_state

    rec_data = json.loads((vectors_dir / "did_plc_recovery_vectors.json").read_text(encoding="utf-8"))
    assert rec_data["v"] == 4
    rec_agent_id = rec_data["agent_id"]
    rec_seed = bytes.fromhex(rec_data["recovery_seed_hex"])
    rec_wide = hashlib.shake_256(b"fatext-v4-recovery-sk\n" + rec_seed).digest(64)
    rec_sc = int.from_bytes(rec_wide, "little") % L_ORDER
    pk_rec_raw = ristretto_encode(pt_mul(rec_sc, BASEPOINT))
    assert base64.b64encode(pk_rec_raw).decode("ascii") == rec_data["pk_recovery_b64"]
    exp_rc = hashlib.sha3_256(
        f"fatext-v4-recovery-commit\n{rec_agent_id}\n{rec_data['pk_recovery_b64']}".encode("utf-8")
    ).hexdigest()
    assert exp_rc == rec_data["recovery_commit_hex"]

    next_rec_seed = bytes.fromhex(rec_data["next_recovery_seed_hex"])
    next_rec_wide = hashlib.shake_256(b"fatext-v4-recovery-sk\n" + next_rec_seed).digest(64)
    next_rec_sc = int.from_bytes(next_rec_wide, "little") % L_ORDER
    next_pk_rec_b64 = base64.b64encode(ristretto_encode(pt_mul(next_rec_sc, BASEPOINT))).decode("ascii")
    exp_next_rc = hashlib.sha3_256(
        f"fatext-v4-recovery-commit\n{rec_agent_id}\n{next_pk_rec_b64}".encode("utf-8")
    ).hexdigest()
    assert exp_next_rc == rec_data["next_recovery_commit_hex"]

    # Verify all 5 chains (PoW, prev_hash, dual signatures, anchor lock, and terminal tombstone)
    anchor_chain = rec_data["chains"]["anchor_chain"]
    fa = rec_data["chains"]["hot_fork_a"]
    fb = rec_data["chains"]["hot_fork_b"]
    rc_chain = rec_data["chains"]["cold_recovered_chain"]
    tb_chain = rec_data["chains"]["terminal_tombstone_chain"]
    for chain_name, chain_obj in rec_data["chains"].items():
        verify_microlog_state(rec_agent_id, chain_obj, min_pow_bits=12)
    assert jcs_bytes(fa[1]) == jcs_bytes(fb[1]) and jcs_bytes(fa[2]) != jcs_bytes(fb[2])

    # Verify 4-law Byzantine CRDT merge laws and commutativity
    laws = rec_data["expected_crdt_laws"]
    frz_ab = merge_microlog_chains(rec_agent_id, fa, fb, min_pow_bits=12)
    frz_ba = merge_microlog_chains(rec_agent_id, fb, fa, min_pow_bits=12)
    assert frz_ab["err_code"] == laws["hot_fork_a_merge_hot_fork_b"] == frz_ba["err_code"]

    st_rc = verify_microlog_state(rec_agent_id, rc_chain, min_pow_bits=12)
    st_tb = verify_microlog_state(rec_agent_id, tb_chain, min_pow_bits=12)
    from verify_relay_registry import merge_microlog_states

    unfrz_lr = merge_microlog_states(frz_ab, st_rc)
    unfrz_rl = merge_microlog_states(st_rc, frz_ab)
    assert unfrz_lr["ok"] == laws["frozen_merge_cold_recovered"]["ok"] == unfrz_rl["ok"]
    assert unfrz_lr["kv"] == laws["frozen_merge_cold_recovered"]["kv"] == unfrz_rl["kv"]
    assert unfrz_lr["recovery_count"] == laws["frozen_merge_cold_recovered"]["recovery_count"] == unfrz_rl["recovery_count"]
    assert unfrz_lr["revoked"] == laws["frozen_merge_cold_recovered"]["revoked"] == unfrz_rl["revoked"]

    tomb_lr = merge_microlog_states(st_rc, st_tb)
    tomb_rl = merge_microlog_states(st_tb, st_rc)
    assert tomb_lr["revoked"] == laws["cold_recovered_merge_tombstone"]["revoked"] == tomb_rl["revoked"]
    assert tomb_lr["revoke_reason"] == laws["cold_recovered_merge_tombstone"]["reason"] == tomb_rl["revoke_reason"]

    rec_ev = rc_chain[-1]
    assert rec_ev["type"] == "recover" and rec_ev["prev_hash"] == hashlib.sha3_256(jcs_bytes(rc_chain[-2])).hexdigest()
    rec_unsigned = {k: v for k, v in rec_ev.items() if k not in ("sig", "sig_recovery")}
    rec_msg = b"fatext-v4-microlog\n" + jcs_bytes(rec_unsigned)
    assert not verify_schnorr(pk_rec_raw, rec_msg + b"x", base64.b64decode(rec_ev["sig_recovery"], validate=True))

    # 6. PQXDH One-Time Hybrid Prekey, NIP-59 Bucket Sizing & Blinded Daily Mailbox vectors
    pqx_data = json.loads((vectors_dir / "pqxdh_blind_mbx_vectors.json").read_text(encoding="utf-8"))
    assert pqx_data["v"] == 4
    pk_b_raw = base64.b64decode(pqx_data["pk_id_b64"], validate=True)
    sk_b_int = int.from_bytes(bytes.fromhex(pqx_data["sk_id_hex"]), "little")
    assert ristretto_encode(pt_mul(sk_b_int, BASEPOINT)) == pk_b_raw

    opk_b = pqx_data["opk_bundle"]
    opk_ek_raw = base64.b64decode(opk_b["ek_kem_b64"], validate=True)
    assert len(opk_ek_raw) == 1216 and check_mlkem768_ek(opk_ek_raw[:1184])
    opk_seed96 = bytes.fromhex(opk_b["seed96_hex"])
    assert len(opk_seed96) == 96
    opk_ml_ek, _ = mlkem768_keygen_internal(opk_seed96[:32], opk_seed96[32:64])
    assert opk_ml_ek == opk_ek_raw[:1184]
    assert x25519_scalar_mult(opk_seed96[64:96], x_base) == opk_ek_raw[1184:1216]
    exp_oid = "opk_" + crockford_b32_20(hashlib.sha3_256(b"fatext-v4-opk-id\n" + opk_b["ek_kem_b64"].encode("ascii")).digest()[:10])[:16]
    assert exp_oid == opk_b["opk_id"]
    opk_msg = f"fatext-v4-opk\n{pqx_data['agent_id']}\n{opk_b['kv']}\n{opk_b['opk_id']}\n{opk_b['ek_kem_b64']}".encode("utf-8")
    assert verify_schnorr(pk_b_raw, opk_msg, base64.b64decode(opk_b["sig_b64"], validate=True))

    for bk in pqx_data["padding_buckets"]:
        n_raw = int(bk["raw_len"])
        exp_pad = 65536 if n_raw > 16384 else (16384 if n_raw > 4096 else (4096 if n_raw > 1024 else 1024))
        assert exp_pad == int(bk["padded_len"])

    seen_mbx_ids: set[str] = set()
    for mb in pqx_data["blind_mailboxes"]:
        dslot = int(mb["day_slot"])
        tw_w = hashlib.shake_256(b"fatext-v4-mbx-tweak\n" + pk_b_raw + dslot.to_bytes(8, "big")).digest(64)
        tw_i = int.from_bytes(tw_w, "little") % L_ORDER
        assert tw_i.to_bytes(32, "little").hex() == mb["tweak_scalar_hex"]
        mbx_sk_int = (sk_b_int + tw_i) % L_ORDER
        assert mbx_sk_int.to_bytes(32, "little").hex() == mb["mbx_sk_hex"]
        mbx_pt_hom = pt_add(ristretto_decode(pk_b_raw), pt_mul(tw_i, BASEPOINT))
        mbx_pk_raw = ristretto_encode(mbx_pt_hom)
        assert ristretto_encode(pt_mul(mbx_sk_int, BASEPOINT)) == mbx_pk_raw
        assert base64.b64encode(mbx_pk_raw).decode("ascii") == mb["mbx_pk_b64"]
        exp_mbx_id = "mbx_" + crockford_b32_20(hashlib.sha3_256(b"fatext-v4-mbx-id\n" + mbx_pk_raw).digest()[:13])
        assert exp_mbx_id == mb["mbx_id"]
        seen_mbx_ids.add(exp_mbx_id)
        empty_h = hashlib.sha3_256(b"").hexdigest()
        h_msg = f"fatext-v4-http\nGET\n/v4/dropbox/{mb['mbx_id']}\n{mb['http_auth_ts']}\n{empty_h}".encode("utf-8")
        assert verify_schnorr(mbx_pk_raw, h_msg, base64.b64decode(mb["http_auth_sig_b64"], validate=True))
    assert len(seen_mbx_ids) == len(pqx_data["blind_mailboxes"])

    # 7. PQ-TreeKEM Logarithmic Path Schedule & BFT-CRDT Tie-Breaking vectors
    tk_data = json.loads((vectors_dir / "pq_treekem_vectors.json").read_text(encoding="utf-8"))
    assert tk_data["v"] == 4 and tk_data["member_count"] == 4 and tk_data["leaf_capacity"] == 4
    assert len(tk_data["members"]) == 4
    for mem in tk_data["members"]:
        mpk = base64.b64decode(mem["pk_id_b64"], validate=True)
        mpt = ristretto_decode(mpk)
        assert not ristretto_equal(mpt, IDENTITY)
        mek = base64.b64decode(mem["ek_kem_b64"], validate=True)
        assert len(mek) == 1216 and check_mlkem768_ek(mek[:1184])

    rid = tk_data["room_id"]
    e2 = tk_data["epoch2_commit_from_leaf0"]
    s_leaf4 = bytes.fromhex(e2["leaf_secret_hex"])
    s_node2 = hashlib.sha3_256(f"fatext-v4-treekem-step\n{rid}\n2\n2\n".encode("utf-8") + s_leaf4).digest()
    s_root1 = hashlib.sha3_256(f"fatext-v4-treekem-step\n{rid}\n2\n1\n".encode("utf-8") + s_node2).digest()
    rk_e2 = hashlib.sha3_256(f"fatext-v4-treekem-rk\n{rid}\n2\n".encode("utf-8") + s_root1).digest()
    assert s_node2.hex() == e2["node2_secret_hex"]
    assert s_root1.hex() == e2["root1_secret_hex"]
    assert rk_e2.hex() == e2["room_key_hex"]
    n2_ek = base64.b64decode(e2["node2_ek_kem_b64"], validate=True)
    assert len(n2_ek) == 1216 and check_mlkem768_ek(n2_ek[:1184])
    n2_seed96 = hashlib.shake_256(b"fatext-v4-treekem-dk\n" + s_node2).digest(96)
    assert mlkem768_keygen_internal(n2_seed96[:32], n2_seed96[32:64])[0] == n2_ek[:1184]
    assert x25519_scalar_mult(n2_seed96[64:96], x_base) == n2_ek[1184:1216]

    e3 = tk_data["epoch3_logarithmic_commit_from_leaf3"]
    n3_ek = base64.b64decode(e3["node3_ek_kem_b64"], validate=True)
    assert len(n3_ek) == 1216 and check_mlkem768_ek(n3_ek[:1184])
    assert e3["populated_copath_resolution"] == [6, 2]
    assert int(e3["logarithmic_box_count"]) == 2  # O(log2(4)) == 2 < N - 1 == 3!
    fork = tk_data["bft_crdt_concurrent_epoch3_fork"]
    assert fork["commit_hash_member1"] != fork["commit_hash_member3"]
    assert fork["winning_commit_hash"] == min(fork["commit_hash_member1"], fork["commit_hash_member3"])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vectors-dir", type=Path, default=ROOT / "vectors")
    args = ap.parse_args()
    try:
        verify_all_vectors(args.vectors_dir)
    except Exception as exc:
        print(f"FAIL vector verification: {exc}", file=sys.stderr)
        return 1
    print("OK all 7 deterministic v4.0 JSON vector suites verified")
    return 0


if __name__ == "__main__":
    sys.exit(main())
