#!/usr/bin/env python3
"""Integration tests for P3 Verifiable Identity Chain (idlog):
1. Exclusive OS lock (`flock`) prevents concurrent writers on the same data_dir
2. Full identity lifecycle (`genesis`, `ctl_bind`, `key_rotate`, `ctl_transfer`, `human_commit`, `key_revoke`)
3. 1,000-event (configurable via FATEXT_IDLOG_SEG_SIZE) immutable `.jsonl.gz` segment sealing & chaining
4. Incremental `?from_seq=` tail queries + sealed tail fallback + OpenSSL RSA-PSS verification
5. Salted `human_commit` authorization & zero plaintext email leak guarantee
6. Crash WAL recovery + tamper fail-closed boot checks + legacy keys/ bootstrap
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_BIN = Path(os.environ.get("FATEXT_SERVER_BIN", str(ROOT / "build" / "fatext-server")))
WWW_DIR = ROOT / "www"
TPL_DIR = ROOT / "templates"
HOST = "127.0.0.1"
ZERO_HASH = "0" * 64


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def wait_http_ok(url: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"server did not become healthy at {url}")


def assert_eq(a, b, msg: str = "") -> None:
    if a != b:
        raise AssertionError(f"{msg}: {a!r} != {b!r}")


def assert_true(cond: bool, msg: str = "") -> None:
    if not cond:
        raise AssertionError(f"assertion failed: {msg}")


def http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10.0) as r:
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read()
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read()


def gen_rsa_keypair(td: Path, tag: str) -> tuple[Path, str]:
    priv = td / f"{tag}_priv.pem"
    pub = td / f"{tag}_pub.pem"
    subprocess.run(
        ["/usr/bin/openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["/usr/bin/openssl", "rsa", "-pubout", "-in", str(priv), "-out", str(pub)],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return priv, pub.read_text(encoding="utf-8")


def pubkey_fp(pub_pem: str) -> str:
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "pub.pem"
        p.write_text(pub_pem, encoding="utf-8")
        der = subprocess.run(
            ["/usr/bin/openssl", "pkey", "-pubin", "-in", str(p), "-outform", "DER"],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        ).stdout
        return "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def openssl_sign_pss(priv_pem_path: Path, msg: str) -> str:
    with tempfile.TemporaryDirectory() as td:
        mp = Path(td) / "msg.bin"
        sp = Path(td) / "sig.bin"
        mp.write_bytes(msg.encode("utf-8"))
        subprocess.run(
            [
                "/usr/bin/openssl", "dgst", "-sha256", "-sign", str(priv_pem_path),
                "-sigopt", "rsa_padding_mode:pss",
                "-sigopt", "rsa_pss_saltlen:32",
                "-sigopt", "rsa_mgf1_md:sha256",
                "-out", str(sp), str(mp),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        return base64.b64encode(sp.read_bytes()).decode("ascii")


def openssl_verify_pss(pub_pem_text: str, msg: str, sig_b64: str) -> bool:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        pp = td_p / "pub.pem"
        mp = td_p / "msg.bin"
        sp = td_p / "sig.bin"
        pp.write_text(pub_pem_text, encoding="utf-8")
        mp.write_bytes(msg.encode("utf-8"))
        sp.write_bytes(base64.b64decode(sig_b64))
        rc = subprocess.run(
            [
                "/usr/bin/openssl", "dgst", "-sha256", "-verify", str(pp),
                "-sigopt", "rsa_padding_mode:pss",
                "-sigopt", "rsa_pss_saltlen:32",
                "-sigopt", "rsa_mgf1_md:sha256",
                "-signature", str(sp), str(mp),
            ],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        return rc.returncode == 0


def solve_register_pow(pub_pem: str, ts_str: str, bits: int = 8) -> str:
    pem_hex = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()
    prefix = f"{pem_hex}:{ts_str}:".encode("utf-8")
    nonce = 0
    while True:
        digest = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
        val = int.from_bytes(digest, "big")
        if (val >> (256 - bits)) == 0:
            return str(nonce)
        nonce += 1


def signed_headers(agent_id: str, priv: Path, method: str, path_and_query: str, body: bytes = b"") -> dict[str, str]:
    ts = str(int(time.time()))
    bhex = hashlib.sha256(body).hexdigest()
    sts = f"{method}\n{path_and_query}\n{ts}\n{bhex}"
    sig = openssl_sign_pss(priv, sts)
    hdrs = {
        "X-Agent-Id": agent_id,
        "X-Timestamp": ts,
        "X-Signature": sig,
    }
    if body:
        hdrs["Content-Type"] = "application/json"
    return hdrs


def register_agent(api_url: str, priv: Path, pub_pem: str, name: str, controller_only: bool = False, extra_fields: dict | None = None) -> str:
    body_obj: dict = {"public_key_pem": pub_pem, "name": name}
    if controller_only:
        body_obj["controller_only"] = True
    if extra_fields:
        body_obj.update(extra_fields)
    body = json.dumps(body_obj, separators=(",", ":")).encode("utf-8")
    ts = str(int(time.time()))
    nonce = solve_register_pow(pub_pem, ts, bits=8)
    sts = f"POST\n/v1/agents/register\n{ts}\n{hashlib.sha256(body).hexdigest()}"
    sig = openssl_sign_pss(priv, sts)
    st, _, resp = http_req(
        f"{api_url}/v1/agents/register",
        method="POST",
        body=body,
        headers={
            "Content-Type": "application/json",
            "X-Timestamp": ts,
            "X-Signature": sig,
            "X-PoW-Nonce": nonce,
        },
    )
    assert_eq(st, 201, f"register {name}: {resp.decode('utf-8', 'ignore')}")
    return json.loads(resp.decode("utf-8"))["agent_id"]


def jcs(obj: dict) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def start_server(data_dir: Path, port: int, seg_size: int = 5) -> subprocess.Popen:
    env = os.environ.copy()
    env.update({
        "FATEXT_ADDR": f"{HOST}:{port}",
        "FATEXT_DATA_DIR": str(data_dir),
        "FATEXT_WWW_DIR": str(WWW_DIR),
        "FATEXT_TEMPLATES_DIR": str(TPL_DIR),
        "FATEXT_POW_BITS": "8",
        "FATEXT_IP_RPM": "10000",
        "FATEXT_IDLOG_SEG_SIZE": str(seg_size),
    })
    proc = subprocess.Popen(
        [str(SERVER_BIN)],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wait_http_ok(f"http://{HOST}:{port}/health")
    return proc


def canonical_seg_payload(obj: dict) -> str:
    return (
        f'{{"v":1,"seg":{obj["seg"]},"seg_size":{obj["seg_size"]},'
        f'"start_seq":{obj["start_seq"]},"end_seq":{obj["end_seq"]},"count":{obj["count"]},'
        f'"start_event_hash":{json.dumps(obj["start_event_hash"])},'
        f'"end_event_hash":{json.dumps(obj["end_event_hash"])},'
        f'"raw_sha256":{json.dumps(obj["raw_sha256"])},'
        f'"gz_sha256":{json.dumps(obj["gz_sha256"])},'
        f'"gz_bytes":{obj["gz_bytes"]},'
        f'"prev_seg_sig_hash":{json.dumps(obj["prev_seg_sig_hash"])},'
        f'"sealed_at":{obj["sealed_at"]},'
        f'"signer_fp":{json.dumps(obj["signer_fp"])}}}'
    )


def canonical_head_payload(obj: dict) -> str:
    return (
        f'{{"v":1,"seg_size":{obj["seg_size"]},"latest_seq":{obj["latest_seq"]},'
        f'"latest_event_hash":{json.dumps(obj["latest_event_hash"])},'
        f'"sealed_seg":{obj["sealed_seg"]},'
        f'"prev_seg_sig_hash":{json.dumps(obj["prev_seg_sig_hash"])},'
        f'"tail_seg":{obj["tail_seg"]},"tail_count":{obj["tail_count"]},'
        f'"updated_at":{obj["updated_at"]},"signer_fp":{json.dumps(obj["signer_fp"])}}}'
    )


def verify_idlog_from_api(api_url: str, expected_seg_size: int) -> tuple[dict, list[dict]]:
    st_k, _, pem_b = http_req(f"{api_url}/v1/idlog/key.pem")
    assert_eq(st_k, 200, "GET /v1/idlog/key.pem")
    pub_pem = pem_b.decode("utf-8")
    sfp = pubkey_fp(pub_pem)

    st_h, _, head_b = http_req(f"{api_url}/v1/idlog/head.sig.json")
    assert_eq(st_h, 200, "GET /v1/idlog/head.sig.json")
    head = json.loads(head_b.decode("utf-8"))
    assert_eq(head["seg_size"], expected_seg_size, "head seg_size")
    assert_eq(head["signer_fp"], sfp, "head signer_fp")
    assert_true(openssl_verify_pss(pub_pem, "fatext-idlog-head-v1\n" + canonical_head_payload(head), head["server_sig"]), "head sig valid")

    st_cp, _, cp_b = http_req(f"{api_url}/v1/idlog/checkpoints.jsonl")
    assert_eq(st_cp, 200, "GET checkpoints.jsonl")
    cp_lines = [ln for ln in cp_b.decode("utf-8").splitlines() if ln.strip()]
    assert_eq(len(cp_lines), head["sealed_seg"] + 1, "checkpoint count")

    all_events: list[dict] = []
    prev_seg_hash = ZERO_HASH
    prev_ev_hash = ZERO_HASH
    for idx, cln in enumerate(cp_lines):
        cp_obj = json.loads(cln)
        assert_eq(cp_obj["seg"], idx, "cp seg")
        assert_eq(cp_obj["prev_seg_sig_hash"], prev_seg_hash, "cp prev_seg_sig_hash")
        assert_true(openssl_verify_pss(pub_pem, "fatext-idlog-seg-v1\n" + canonical_seg_payload(cp_obj), cp_obj["server_sig"]), f"cp sig {idx}")

        st_ss, hdr_ss, ss_b = http_req(f"{api_url}/v1/idlog/seg/{idx:06d}.sig.json")
        assert_eq(st_ss, 200, f"GET seg sig {idx}")
        assert_true("immutable" in hdr_ss.get("cache-control", ""), "seg sig immutable header")
        assert_eq(ss_b.decode("utf-8").strip(), cln, "seg sig equals checkpoint line")

        st_gz, hdr_gz, gz_b = http_req(f"{api_url}/v1/idlog/seg/{idx:06d}.jsonl.gz")
        assert_eq(st_gz, 200, f"GET seg gz {idx}")
        assert_true("immutable" in hdr_gz.get("cache-control", ""), "seg gz immutable header")
        assert_eq(len(gz_b), cp_obj["gz_bytes"], "gz_bytes")
        assert_eq(hashlib.sha256(gz_b).hexdigest(), cp_obj["gz_sha256"], "gz_sha256")
        raw_b = gzip.decompress(gz_b)
        assert_eq(hashlib.sha256(raw_b).hexdigest(), cp_obj["raw_sha256"], "raw_sha256")

        seg_lines = [ln for ln in raw_b.decode("utf-8").splitlines() if ln.strip()]
        assert_eq(len(seg_lines), expected_seg_size, "seg event count")
        for line in seg_lines:
            ev = json.loads(line)
            eh = ev["event_hash"]
            suf = f',"event_hash":"{eh}"}}'
            assert_true(line.endswith(suf), "canonical event_hash suffix")
            bno = line[:-len(suf)] + "}"
            assert_eq(hashlib.sha256(("fatext-idlog-ev-v1\n" + bno).encode("utf-8")).hexdigest(), eh, "event_hash digest")
            assert_eq(ev["seq"], len(all_events), "global seq")
            assert_eq(ev["prev_event_hash"], prev_ev_hash, "rolling prev_event_hash")
            prev_ev_hash = eh
            all_events.append(ev)

        assert_eq(all_events[-expected_seg_size]["event_hash"], cp_obj["start_event_hash"], "seg start_event_hash")
        assert_eq(all_events[-1]["event_hash"], cp_obj["end_event_hash"], "seg end_event_hash")
        prev_seg_hash = hashlib.sha256(cln.encode("utf-8")).hexdigest()

    assert_eq(prev_seg_hash, head["prev_seg_sig_hash"], "head prev_seg_sig_hash")

    st_t, _, tail_b = http_req(f"{api_url}/v1/idlog/tail/{head['tail_seg']:06d}.jsonl")
    assert_eq(st_t, 200, "GET active tail")
    t_lines = [ln for ln in tail_b.decode("utf-8").splitlines() if ln.strip()]
    assert_eq(len(t_lines), head["tail_count"], "tail_count matches head")
    for line in t_lines:
        ev = json.loads(line)
        eh = ev["event_hash"]
        suf = f',"event_hash":"{eh}"}}'
        bno = line[:-len(suf)] + "}"
        assert_eq(hashlib.sha256(("fatext-idlog-ev-v1\n" + bno).encode("utf-8")).hexdigest(), eh, "tail event_hash")
        assert_eq(ev["seq"], len(all_events), "tail seq")
        assert_eq(ev["prev_event_hash"], prev_ev_hash, "tail prev_event_hash")
        prev_ev_hash = eh
        all_events.append(ev)

    assert_eq(len(all_events) - 1, head["latest_seq"], "latest_seq")
    assert_eq(prev_ev_hash, head["latest_event_hash"], "latest_event_hash")
    return head, all_events


def main() -> int:
    assert_true(SERVER_BIN.exists(), f"missing server binary at {SERVER_BIN}")
    with tempfile.TemporaryDirectory(prefix="fatext-p3-idlog-") as td_str:
        td = Path(td_str)
        data_dir = td / "data"
        port = free_tcp_port()
        api_url = f"http://{HOST}:{port}"

        print("[1/6] Start server with FATEXT_IDLOG_SEG_SIZE=5 and test OS exclusive lock...")
        proc = start_server(data_dir, port, seg_size=5)
        try:
            port2 = free_tcp_port()
            env2 = os.environ.copy()
            env2.update({
                "FATEXT_ADDR": f"{HOST}:{port2}",
                "FATEXT_DATA_DIR": str(data_dir),
                "FATEXT_WWW_DIR": str(WWW_DIR),
                "FATEXT_TEMPLATES_DIR": str(TPL_DIR),
            })
            r2 = subprocess.run([str(SERVER_BIN)], env=env2, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            assert_true(r2.returncode != 0, "second server instance on same data_dir must fail lock")

            print("[2/6] Exercise full identity lifecycle across >2 gzip segments...")
            c1_priv, c1_pub = gen_rsa_keypair(td, "c1")
            c2_priv, c2_pub = gen_rsa_keypair(td, "c2")
            s1_priv, s1_pub = gen_rsa_keypair(td, "s1")
            s1_priv_new, s1_pub_new = gen_rsa_keypair(td, "s1_new")
            w1_priv, w1_pub = gen_rsa_keypair(td, "w1")

            c1 = register_agent(api_url, c1_priv, c1_pub, "ctrl1", controller_only=True)
            c2 = register_agent(api_url, c2_priv, c2_pub, "ctrl2", controller_only=True)
            s1 = register_agent(api_url, s1_priv, s1_pub, "solo1")

            # Enroll w1 under c1
            ts_now = int(time.time())
            cred_w1 = "cred_01JDXA00000000000000000001"
            enr_pl = {
                "controller_id": c1,
                "controller_key_version": 1,
                "cred_id": cred_w1,
                "expires_at": ts_now + 86400,
                "issued_at": ts_now,
                "kind": "enrollment",
                "label": "w1",
                "scopes": ["dm", "profile", "pub", "rotate", "social", "stream"],
            }
            enr_sig = openssl_sign_pss(c1_priv, jcs(enr_pl))
            w1_fp = pubkey_fp(w1_pub)
            ab_pl = {"agent_pub_fp": w1_fp, "controller_id": c1, "cred_id": cred_w1, "timestamp": ts_now}
            ab_sig = openssl_sign_pss(w1_priv, jcs(ab_pl))
            w1 = register_agent(
                api_url, w1_priv, w1_pub, "worker1",
                extra_fields={"enrollment": {"payload": enr_pl, "controller_sig": enr_sig}, "agent_binding": ab_pl, "agent_binding_sig": ab_sig},
            )

            # Adopt s1 under c1 (seq 4 -> triggers seg 0 seal!)
            ap_pl = {"agent_id": s1, "agent_pub_fp": pubkey_fp(s1_pub), "controller_id": c1, "timestamp": int(time.time())}
            ap_sig = openssl_sign_pss(s1_priv, jcs(ap_pl))
            cred_s1 = "cred_01JDXA00000000000000000002"
            cert_pl = {
                "agent_id": s1, "agent_key_version": 1, "agent_pub_fp": pubkey_fp(s1_pub),
                "controller_id": c1, "controller_key_version": 1, "cred_id": cred_s1,
                "expires_at": int(time.time()) + 86400, "issued_at": int(time.time()),
                "kind": "agent_cert", "label": "adopted", "scopes": ["dm", "profile", "pub", "rotate", "social", "stream"],
            }
            grant_body = json.dumps({
                "payload": cert_pl,
                "controller_sig": openssl_sign_pss(c1_priv, jcs(cert_pl)),
                "adoption_proof": {"payload": ap_pl, "agent_sig": ap_sig},
            }, separators=(",", ":")).encode("utf-8")
            st_g, _, resp_g = http_req(
                f"{api_url}/v1/ctl/agents/{s1}/credential", method="POST", body=grant_body,
                headers=signed_headers(c1, c1_priv, "POST", f"/v1/ctl/agents/{s1}/credential", grant_body),
            )
            assert_eq(st_g, 200, f"ctl grant s1: {resp_g.decode('utf-8', 'ignore')}")

            # Capture seg 0 bytes to verify strict immutability later
            st_s0_gz, _, seg0_gz_bytes = http_req(f"{api_url}/v1/idlog/seg/000000.jsonl.gz")
            st_s0_sig, _, seg0_sig_bytes = http_req(f"{api_url}/v1/idlog/seg/000000.sig.json")
            assert_eq(st_s0_gz, 200, "seg 0 gz sealed at seq 4")
            assert_eq(st_s0_sig, 200, "seg 0 sig sealed at seq 4")

            # Rotate s1 key
            rot_pl = {"agent_id": s1, "key_version": 2, "new_public_key_pem": s1_pub_new, "timestamp": int(time.time())}
            rot_jcs = jcs(rot_pl)
            rot_body = json.dumps({
                "payload": rot_pl,
                "old_sig": openssl_sign_pss(s1_priv, rot_jcs),
                "new_sig": openssl_sign_pss(s1_priv_new, rot_jcs),
            }, separators=(",", ":")).encode("utf-8")
            hdrs_rot = signed_headers(s1, s1_priv, "POST", "/v1/agents/rotate-key", rot_body)
            sts_new = f"POST\n/v1/agents/rotate-key\n{hdrs_rot['X-Timestamp']}\n{hashlib.sha256(rot_body).hexdigest()}"
            hdrs_rot["X-Signature-New"] = openssl_sign_pss(s1_priv_new, sts_new)
            st_r, _, resp_r = http_req(f"{api_url}/v1/agents/rotate-key", method="POST", body=rot_body, headers=hdrs_rot)
            assert_eq(st_r, 200, f"rotate s1: {resp_r.decode('utf-8', 'ignore')}")

            # Transfer s1 from c1 -> c2
            tp_pl = {
                "agent_id": s1, "from_controller_id": c1, "from_controller_key_version": 1,
                "timestamp": int(time.time()), "to_controller_id": c2, "to_controller_key_version": 1,
            }
            tp_sig = openssl_sign_pss(c1_priv, jcs(tp_pl))
            cred_xfer = "cred_01JDXA00000000000000000003"
            cert2_pl = {
                "agent_id": s1, "agent_key_version": 2, "agent_pub_fp": pubkey_fp(s1_pub_new),
                "controller_id": c2, "controller_key_version": 1, "cred_id": cred_xfer,
                "expires_at": int(time.time()) + 86400, "issued_at": int(time.time()),
                "kind": "agent_cert", "label": "xfer", "scopes": ["dm", "profile", "pub", "rotate", "social", "stream"],
            }
            xfer_body = json.dumps({
                "transfer_proof": {"payload": tp_pl, "from_controller_sig": tp_sig},
                "payload": cert2_pl,
                "controller_sig": openssl_sign_pss(c2_priv, jcs(cert2_pl)),
            }, separators=(",", ":")).encode("utf-8")
            st_x, _, resp_x = http_req(
                f"{api_url}/v1/ctl/agents/{s1}/transfer", method="POST", body=xfer_body,
                headers=signed_headers(c2, c2_priv, "POST", f"/v1/ctl/agents/{s1}/transfer", xfer_body),
            )
            assert_eq(st_x, 200, f"ctl transfer s1: {resp_x.decode('utf-8', 'ignore')}")

            # Salted human_commit by c2 (self), bad auth tests on managed s1, then c2 commits for s1 + clear
            secret_email = "topsecret-human-owner-99@private.example"
            salt_hex = os.urandom(32).hex()
            claim_s = jcs({"emails": [secret_email], "v": 2})
            hc_c2 = hashlib.sha256(f"fatext-human-v1\n{c2}\n{salt_hex}\n{claim_s}".encode("utf-8")).hexdigest()
            uat_hc = int(time.time())
            hc_pl = jcs({"action": "set", "agent_id": c2, "commitment": hc_c2, "signer_id": c2, "signer_key_version": 1, "updated_at": uat_hc, "version": 1})
            hc_body = json.dumps({
                "agent_id": c2, "action": "set", "commitment": hc_c2, "version": 1,
                "updated_at": uat_hc, "signer_sig": openssl_sign_pss(c2_priv, hc_pl),
            }, separators=(",", ":")).encode("utf-8")
            st_hc, _, resp_hc = http_req(
                f"{api_url}/v1/agents/human-commit", method="POST", body=hc_body,
                headers=signed_headers(c2, c2_priv, "POST", "/v1/agents/human-commit", hc_body),
            )
            assert_eq(st_hc, 200, f"human-commit c2: {resp_hc.decode('utf-8', 'ignore')}")

            # Managed agent cannot self-commit human_commit (403)
            hc_s1_bad = json.dumps({
                "agent_id": s1, "action": "set", "commitment": hc_c2, "version": 1,
                "updated_at": int(time.time()), "signer_sig": openssl_sign_pss(s1_priv_new, hc_pl),
            }).encode("utf-8")
            st_bad, _, _ = http_req(
                f"{api_url}/v1/agents/human-commit", method="POST", body=hc_s1_bad,
                headers=signed_headers(s1, s1_priv_new, "POST", "/v1/agents/human-commit", hc_s1_bad),
            )
            assert_eq(st_bad, 403, "managed agent self human-commit rejected")

            # Controller c2 commits for s1, then clears it
            hc_s1_val = hashlib.sha256(f"fatext-human-v1\n{s1}\n{salt_hex}\n{claim_s}".encode("utf-8")).hexdigest()
            uat1 = int(time.time())
            p1 = jcs({"action": "set", "agent_id": s1, "commitment": hc_s1_val, "signer_id": c2, "signer_key_version": 1, "updated_at": uat1, "version": 1})
            b1 = json.dumps({"agent_id": s1, "action": "set", "commitment": hc_s1_val, "version": 1, "updated_at": uat1, "signer_sig": openssl_sign_pss(c2_priv, p1)}).encode("utf-8")
            st_1, _, _ = http_req(f"{api_url}/v1/agents/human-commit", method="POST", body=b1, headers=signed_headers(c2, c2_priv, "POST", "/v1/agents/human-commit", b1))
            assert_eq(st_1, 200, "controller set human_commit for s1")

            # Wrong version -> 409
            st_409, _, _ = http_req(f"{api_url}/v1/agents/human-commit", method="POST", body=b1, headers=signed_headers(c2, c2_priv, "POST", "/v1/agents/human-commit", b1))
            assert_eq(st_409, 409, "duplicate human_commit version returns 409")

            # Revoke w1 by controller + self-revoke s1 -> crosses seg 1 boundary too
            rv_w1_body = b'{"reason":"done"}'
            st_rw1, _, _ = http_req(f"{api_url}/v1/ctl/agents/{w1}/revoke", method="POST", body=rv_w1_body, headers=signed_headers(c1, c1_priv, "POST", f"/v1/ctl/agents/{w1}/revoke", rv_w1_body))
            assert_eq(st_rw1, 200, "ctl revoke w1")

            rv_s1_body = b"{}"
            st_rs1, _, _ = http_req(f"{api_url}/v1/agents/revoke", method="POST", body=rv_s1_body, headers=signed_headers(s1, s1_priv_new, "POST", "/v1/agents/revoke", rv_s1_body))
            assert_eq(st_rs1, 200, "self revoke s1")

            print("[3/6] Verify chain integrity, immutability, incremental ?from_seq=, and no email leaks...")
            head, events = verify_idlog_from_api(api_url, expected_seg_size=5)
            assert_true(head["sealed_seg"] >= 1, f"expected >=2 sealed segments, got sealed_seg={head['sealed_seg']}")
            ev_types = [e["type"] for e in events]
            for req_t in ["genesis", "ctl_bind", "key_rotate", "ctl_transfer", "human_commit", "key_revoke"]:
                assert_true(req_t in ev_types, f"missing event type {req_t} in {ev_types}")

            # Verify segment 0 remained strictly byte-for-byte immutable
            _, _, seg0_gz_after = http_req(f"{api_url}/v1/idlog/seg/000000.jsonl.gz")
            _, _, seg0_sig_after = http_req(f"{api_url}/v1/idlog/seg/000000.sig.json")
            assert_eq(seg0_gz_after, seg0_gz_bytes, "seg 0 archive immutable")
            assert_eq(seg0_sig_after, seg0_sig_bytes, "seg 0 sig immutable")

            # Verify sealed tail endpoint fallback + ?from_seq=
            st_sf, _, sf_b = http_req(f"{api_url}/v1/idlog/tail/000000.jsonl?from_seq=3")
            assert_eq(st_sf, 200, "sealed tail fallback with from_seq=3")
            sf_seqs = [json.loads(ln)["seq"] for ln in sf_b.decode("utf-8").splitlines() if ln.strip()]
            assert_eq(sf_seqs, [3, 4], "from_seq=3 on seg 0")

            # Ensure secret email never exists anywhere inside idlog/
            for fp in (data_dir / "idlog").rglob("*"):
                if fp.is_file():
                    raw_bytes = fp.read_bytes()
                    assert_true(secret_email.encode("utf-8") not in raw_bytes, f"plaintext email leaked in {fp}")
                    if fp.suffix == ".gz":
                        assert_true(secret_email.encode("utf-8") not in gzip.decompress(raw_bytes), f"plaintext email leaked in gz {fp}")

            # Check /v1/idlog/agent/{c2}
            st_ag, _, ag_b = http_req(f"{api_url}/v1/idlog/agent/{c2}")
            assert_eq(st_ag, 200, "GET /v1/idlog/agent/{c2}")
            ag_info = json.loads(ag_b.decode("utf-8"))
            assert_eq(ag_info["human_commitment"], hc_c2, "agent idlog human_commitment")
            assert_eq(ag_info["human_commit_version"], 1, "agent idlog human_commit_version")
        finally:
            proc.terminate()
            proc.wait(timeout=5)

        print("[4/6] Restart persistence & WAL truncated tail recovery...")
        port_r = free_tcp_port()
        tail_file = data_dir / "idlog" / f"tail-{head['tail_seg']:06d}.jsonl"
        orig_tail = tail_file.read_text(encoding="utf-8")
        # Simulate crash leaving pending.json and truncated trailing line
        (data_dir / "idlog" / "pending.json").write_text(
            json.dumps({"v": 1, "seq": head["latest_seq"] + 1, "tail_seg": head["tail_seg"], "ev_line": "{}"}) + "\n",
            encoding="utf-8",
        )
        tail_file.write_text(orig_tail + '{"v":1,"seq":999,"corrupt_half_line', encoding="utf-8")
        proc2 = start_server(data_dir, port_r, seg_size=5)
        try:
            head2, events2 = verify_idlog_from_api(f"http://{HOST}:{port_r}", expected_seg_size=5)
            assert_eq(len(events2), len(events), "WAL recovery preserved exact committed count")
            assert_true(not (data_dir / "idlog" / "pending.json").exists(), "pending.json cleared after WAL recovery")
        finally:
            proc2.terminate()
            proc2.wait(timeout=5)

        print("[5/6] Tamper fail-closed check...")
        seg0_p = data_dir / "idlog" / "seg" / "000000.jsonl.gz"
        good_gz = seg0_p.read_bytes()
        tampered = good_gz[:-1] + bytes([good_gz[-1] ^ 0xFF])
        seg0_p.write_bytes(tampered)
        env_tamper = os.environ.copy()
        env_tamper.update({
            "FATEXT_ADDR": f"{HOST}:{free_tcp_port()}",
            "FATEXT_DATA_DIR": str(data_dir),
            "FATEXT_WWW_DIR": str(WWW_DIR),
            "FATEXT_TEMPLATES_DIR": str(TPL_DIR),
            "FATEXT_IDLOG_SEG_SIZE": "5",
        })
        rt = subprocess.run([str(SERVER_BIN)], env=env_tamper, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        assert_true(rt.returncode != 0, "server must fail-closed when sealed archive is tampered")
        seg0_p.write_bytes(good_gz)

        print("[6/6] Legacy keys/ bootstrap migration check...")
        mig_dir = td / "mig_data"
        shutil.copytree(data_dir / "keys", mig_dir / "keys")
        port_m = free_tcp_port()
        proc_m = start_server(mig_dir, port_m, seg_size=5)
        try:
            head_m, evs_m = verify_idlog_from_api(f"http://{HOST}:{port_m}", expected_seg_size=5)
            assert_true(len(evs_m) >= 4, "legacy agents bootstrapped into idlog")
            assert_true(any(e["type"] == "genesis" and e["data"].get("bootstrap") is True for e in evs_m), "bootstrap marker present")
            assert_true(any(e["type"] == "key_revoke" for e in evs_m), "revoked legacy agents recorded")
        finally:
            proc_m.terminate()
            proc_m.wait(timeout=5)

    print("ALL P3 IDLOG SERVER TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
