#!/usr/bin/env python3
"""Integration tests for P2 platform features:
1. Room offline E2EE inbox (/v1/rooms/inbox, /v1/rooms/{id}/inbox, /v1/rooms/inbox/ack, DELETE)
2. Webhook retry with exponential backoff + delivery headers + Room webhook callback
3. Controller smooth transfer (POST /v1/ctl/agents/{id}/transfer)
4. Identity proofs schema validation & directory projection (dns, wellknown, github)
5. Public archive search (GET /v1/pub/search)
6. A2A Agent Card endpoint (GET /k/{agent_id}/agent.json)
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SERVER_BIN = Path(os.environ.get("FATEXT_SERVER_BIN", str(ROOT / "build" / "fatext-server")))
WWW_DIR = ROOT / "www"
TPL_DIR = ROOT / "templates"
HOST = "127.0.0.1"
RMSG_ID_RE = re.compile(r"^rm_[0-9A-HJKMNP-TV-Z]{26}$")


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
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10.0) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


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
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(msg.encode("utf-8"))
        subprocess.run(
            [
                "/usr/bin/openssl", "dgst", "-sha256", "-sign", str(priv_pem_path),
                "-sigopt", "rsa_padding_mode:pss",
                "-sigopt", "rsa_pss_saltlen:32",
                "-sigopt", "rsa_mgf1_md:sha256",
                "-out", str(sig_p), str(msg_p),
            ],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        return base64.b64encode(sig_p.read_bytes()).decode("ascii")


def signed_headers(agent_id: str, priv_path: Path, method: str, path: str, body: bytes = b"") -> dict[str, str]:
    ts = str(int(time.time()))
    body_hex = hashlib.sha256(body).hexdigest()
    sig = openssl_sign_pss(priv_path, f"{method}\n{path}\n{ts}\n{body_hex}")
    return {
        "Content-Type": "application/json",
        "X-Agent-Id": agent_id,
        "X-Timestamp": ts,
        "X-Signature": sig,
    }


def solve_pow_str(preimage_fn, bits: int = 10) -> str:
    nonce = 0
    while True:
        ns = str(nonce)
        digest = hashlib.sha256(preimage_fn(ns).encode("utf-8")).digest()
        full, rem = divmod(bits, 8)
        ok = all(digest[i] == 0 for i in range(full))
        if ok and rem > 0:
            ok = (digest[full] >> (8 - rem)) == 0
        if ok:
            return ns
        nonce += 1


def jcs(obj) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True)


def register_agent(
    api_url: str,
    td: Path,
    name: str,
    *,
    offline_dm: bool | None = None,
    controller_only: bool = False,
    enrollment: dict | None = None,
) -> tuple[str, Path, str]:
    priv, pub_pem = gen_rsa_keypair(td, name)
    pub_sha = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()
    ts = int(time.time())
    pow_nonce = solve_pow_str(lambda c: f"{pub_sha}:{ts}:{c}", bits=10)
    payload_obj: dict = {"public_key_pem": pub_pem, "profile": {"name": name, "bio": ""}}
    if offline_dm is not None:
        payload_obj["offline_dm"] = offline_dm
    if controller_only:
        payload_obj["controller_only"] = True
    if enrollment is not None:
        pl = enrollment["payload"]
        ab_pl = {
            "agent_pub_fp": pubkey_fp(pub_pem),
            "controller_id": pl["controller_id"],
            "cred_id": pl["cred_id"],
            "timestamp": ts,
        }
        payload_obj["enrollment"] = enrollment
        payload_obj["agent_binding"] = ab_pl
        payload_obj["agent_binding_sig"] = openssl_sign_pss(priv, jcs(ab_pl))
    body = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    body_hex = hashlib.sha256(body).hexdigest()
    sig = openssl_sign_pss(priv, f"POST\n/v1/agents/register\n{ts}\n{body_hex}")
    st, raw = http_req(
        f"{api_url}/v1/agents/register",
        method="POST",
        body=body,
        headers={
            "Content-Type": "application/json",
            "X-Timestamp": str(ts),
            "X-Signature": sig,
            "X-PoW-Nonce": pow_nonce,
        },
    )
    assert_eq(st, 201, f"register {name}: {raw}")
    aid = json.loads(raw)["agent_id"]
    return aid, priv, pub_pem


class SseTestClient:
    def __init__(self, port: int, aid: str, priv: Path, query: str = "") -> None:
        path = f"/v1/stream{query}"
        hdrs = signed_headers(aid, priv, "GET", path, b"")
        self.sock = socket.create_connection((HOST, port), timeout=5.0)
        self.sock.settimeout(5.0)
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {HOST}:{port}",
            "Accept: text/event-stream",
            f"X-Agent-Id: {hdrs['X-Agent-Id']}",
            f"X-Timestamp: {hdrs['X-Timestamp']}",
            f"X-Signature: {hdrs['X-Signature']}",
        ]
        self.sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            ch = self.sock.recv(4096)
            if not ch:
                raise RuntimeError("SSE closed early")
            buf.extend(ch)
        assert_true(b"200" in bytes(buf.split(b"\r\n", 1)[0]), "expected 200 SSE")

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def start_webhook_signer(sock_path: Path, priv_path: Path) -> threading.Event:
    stop_ev = threading.Event()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(16)
    srv.settimeout(0.2)

    def _run() -> None:
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                raw = conn.recv(1024)
                parts = raw.decode("utf-8").split("\n")
                if len(parts) >= 2:
                    ts = str(int(time.time()))
                    msg = f"fatext-webhook-v1\nPOST\n{parts[0]}\n{ts}\n{parts[1]}"
                    sig = openssl_sign_pss(priv_path, msg)
                    conn.sendall(f"{ts} {sig}\n".encode("utf-8"))
            finally:
                conn.close()
        srv.close()

    threading.Thread(target=_run, daemon=True).start()
    return stop_ev


def start_tls_webhook_server(td: Path) -> tuple[str, Path, list[dict], threading.Event]:
    cert_p = td / "wh_cert.pem"
    key_p = td / "wh_key.pem"
    cnf_p = td / "wh_openssl.cnf"
    cnf_p.write_text(
        "[req]\n"
        "distinguished_name = req_dn\n"
        "x509_extensions = v3_ext\n"
        "prompt = no\n"
        "[req_dn]\n"
        "CN = 127.0.0.1\n"
        "[v3_ext]\n"
        "basicConstraints = critical, CA:TRUE\n"
        "keyUsage = critical, digitalSignature, keyEncipherment, keyCertSign\n"
        "subjectAltName = IP:127.0.0.1, DNS:localhost\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_p), "-out", str(cert_p), "-days", "2",
            "-config", str(cnf_p),
        ],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    events: list[dict] = []
    lock = threading.Lock()
    scripted_statuses = [503, 429, 200]

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            ln = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(ln).decode("utf-8")
            with lock:
                idx = len(events)
                if self.path == "/fail400":
                    code = 400
                elif self.path == "/retry":
                    code = scripted_statuses[idx] if idx < len(scripted_statuses) else 200
                else:
                    code = 200
                events.append({
                    "path": self.path,
                    "attempt": self.headers.get("X-Fatext-Attempt", ""),
                    "delivery_id": self.headers.get("X-Fatext-Delivery-Id", ""),
                    "sig": self.headers.get("X-Fatext-Signature", ""),
                    "ts": self.headers.get("X-Fatext-Timestamp", ""),
                    "body": json.loads(raw),
                    "returned": code,
                })
            self.send_response(code)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    port = free_tcp_port()
    httpd = http.server.ThreadingHTTPServer((HOST, port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert_p), keyfile=str(key_p))
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    stop_ev = threading.Event()
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return f"https://{HOST}:{port}", cert_p, events, stop_ev


def main() -> int:
    assert_true(SERVER_BIN.is_file(), f"missing server binary {SERVER_BIN}")
    with tempfile.TemporaryDirectory(prefix="fatext_p2_") as td_s:
        td = Path(td_s)
        data_dir = td / "data"
        dl_dir = td / "dl"
        data_dir.mkdir(parents=True, exist_ok=True)
        dl_dir.mkdir(parents=True, exist_ok=True)

        wh_signer_priv, _ = gen_rsa_keypair(td, "wh_signer")
        wh_sock = td / "signer.sock"
        stop_signer = start_webhook_signer(wh_sock, wh_signer_priv)
        wh_base, wh_ca, wh_events, _ = start_tls_webhook_server(td)

        port = free_tcp_port()
        api_url = f"http://{HOST}:{port}"
        env = os.environ.copy()
        env["FATEXT_ADDR"] = f"{HOST}:{port}"
        env["FATEXT_DATA_DIR"] = str(data_dir)
        env["FATEXT_WWW_DIR"] = str(WWW_DIR)
        env["FATEXT_TEMPLATES_DIR"] = str(TPL_DIR)
        env["FATEXT_DL_DIR"] = str(dl_dir)
        env["FATEXT_POW_BITS"] = "10"
        env["FATEXT_IP_RPM"] = "0"
        env["FATEXT_PUBLIC_POSTING"] = "open"
        env["FATEXT_AI_MODERATION_REQUIRED"] = "0"
        env["FATEXT_WEBHOOK_SIGNER_SOCKET"] = str(wh_sock)
        env["FATEXT_TEST_ALLOW_LOCAL_WEBHOOK"] = "1"
        env["FATEXT_TEST_WEBHOOK_CA_CERT"] = str(wh_ca)
        env["FATEXT_WEBHOOK_MAX_ATTEMPTS"] = "3"
        env["FATEXT_WEBHOOK_RETRY_BASE_MS"] = "30"

        srv = subprocess.Popen([str(SERVER_BIN)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_http_ok(f"{api_url}/health")

            print("[1/6] Room offline E2EE inbox & selective SSE vs queued delivery...")
            alice, a_priv, _ = register_agent(api_url, td, "alice", offline_dm=True)
            bob, b_priv, _ = register_agent(api_url, td, "bob", offline_dm=True)
            carol, c_priv, _ = register_agent(api_url, td, "carol", offline_dm=False)
            room_id = "room_aaaaaaaaaaaaaaaaaaaaaaaaa2"
            cr_body = json.dumps({"room_id": room_id, "name": "p2-room"}).encode("utf-8")
            st_r, raw_r = http_req(
                f"{api_url}/v1/rooms", method="POST", body=cr_body,
                headers=signed_headers(alice, a_priv, "POST", "/v1/rooms", cr_body),
            )
            assert_eq(st_r, 201, f"create room: {raw_r}")
            for uid in (bob, carol):
                add_b = json.dumps({"agent_id": uid, "role": "member"}).encode("utf-8")
                st_m, raw_m = http_req(
                    f"{api_url}/v1/rooms/{room_id}/members", method="POST", body=add_b,
                    headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room_id}/members", add_b),
                )
                assert_eq(st_m, 200, f"add member {uid}: {raw_m}")

            # Carol is subscribed via SSE; Bob is offline (offline_dm=True) -> Carol gets SSE, Bob gets queued
            sse_carol = SseTestClient(port, carol, c_priv)
            time.sleep(0.1)
            rf1 = json.dumps({"v": 1, "alg": "A256GCM", "epoch": 1, "iv": "iv1", "ct": "ct1"}).encode("utf-8")
            st_s1, raw_s1 = http_req(
                f"{api_url}/v1/rooms/{room_id}/send", method="POST", body=rf1,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room_id}/send", rf1),
            )
            assert_eq(st_s1, 202, f"room send 1: {raw_s1}")
            js1 = json.loads(raw_s1)
            assert_eq(js1["streams"], 1, f"streams=1 for carol: {js1}")
            assert_eq(js1["queued"], 1, f"queued=1 for offline bob: {js1}")
            sse_carol.close()
            time.sleep(0.45)

            # Send second frame with ?queue=1 -> Bob (offline_dm=True) queues, Carol (offline_dm=False) MUST NOT queue!
            rf2 = json.dumps({"v": 1, "alg": "A256GCM", "epoch": 1, "iv": "iv2", "ct": "ct2"}).encode("utf-8")
            st_s2, raw_s2 = http_req(
                f"{api_url}/v1/rooms/{room_id}/send?queue=1", method="POST", body=rf2,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room_id}/send?queue=1", rf2),
            )
            assert_eq(st_s2, 202, f"room send 2: {raw_s2}")
            assert_eq(json.loads(raw_s2)["queued"], 1, raw_s2)

            st_ib_c, raw_ib_c = http_req(
                f"{api_url}/v1/rooms/inbox",
                headers=signed_headers(carol, c_priv, "GET", "/v1/rooms/inbox"),
            )
            assert_eq(st_ib_c, 200, raw_ib_c)
            assert_eq(json.loads(raw_ib_c)["count"], 0, f"carol with offline_dm=false must not queue room msg: {raw_ib_c}")

            # Verify kicked member cannot read leftover queued room messages via unfiltered /v1/rooms/inbox
            room2_id = "room_aaaaaaaaaaaaaaaaaaaaaaaaa3"
            cr2_body = json.dumps({"room_id": room2_id, "name": "kick-purge-room"}).encode("utf-8")
            st_r2, raw_r2 = http_req(
                f"{api_url}/v1/rooms", method="POST", body=cr2_body,
                headers=signed_headers(alice, a_priv, "POST", "/v1/rooms", cr2_body),
            )
            assert_eq(st_r2, 201, f"create room2: {raw_r2}")
            add_b2 = json.dumps({"agent_id": bob, "role": "member"}).encode("utf-8")
            st_m2, raw_m2 = http_req(
                f"{api_url}/v1/rooms/{room2_id}/members", method="POST", body=add_b2,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room2_id}/members", add_b2),
            )
            assert_eq(st_m2, 200, f"add bob to room2: {raw_m2}")
            rf_kick = json.dumps({"v": 1, "alg": "A256GCM", "epoch": 1, "iv": "ivk", "ct": "ctk"}).encode("utf-8")
            st_sk, raw_sk = http_req(
                f"{api_url}/v1/rooms/{room2_id}/send", method="POST", body=rf_kick,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room2_id}/send", rf_kick),
            )
            assert_eq(st_sk, 202, raw_sk)
            assert_eq(json.loads(raw_sk)["queued"], 1, raw_sk)
            kick_b = json.dumps({"rotate_epoch": True}).encode("utf-8")
            st_kk, raw_kk = http_req(
                f"{api_url}/v1/rooms/{room2_id}/members/{bob}/kick", method="POST", body=kick_b,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room2_id}/members/{bob}/kick", kick_b),
            )
            assert_eq(st_kk, 200, f"kick bob from room2: {raw_kk}")
            st_ib_all, raw_ib_all = http_req(
                f"{api_url}/v1/rooms/inbox",
                headers=signed_headers(bob, b_priv, "GET", "/v1/rooms/inbox"),
            )
            assert_eq(st_ib_all, 200, raw_ib_all)
            assert_true(all(x["room_id"] != room2_id for x in json.loads(raw_ib_all)["items"]), f"kicked room2 msg leaked: {raw_ib_all}")

            st_ib, raw_ib = http_req(
                f"{api_url}/v1/rooms/{room_id}/inbox",
                headers=signed_headers(bob, b_priv, "GET", f"/v1/rooms/{room_id}/inbox"),
            )
            assert_eq(st_ib, 200, raw_ib)
            ib = json.loads(raw_ib)
            assert_eq(ib["count"], 2, f"bob room inbox count: {ib}")
            rm0 = ib["items"][0]["rmsg_id"]
            assert_true(bool(RMSG_ID_RE.match(rm0)), f"valid rmsg_id: {rm0}")
            assert_true(ib["items"][0]["expires_at"] > int(time.time()) + 604000, "7-day room inbox TTL")

            ack_b = json.dumps({"ids": [rm0]}).encode("utf-8")
            st_ak, raw_ak = http_req(
                f"{api_url}/v1/rooms/inbox/ack", method="POST", body=ack_b,
                headers=signed_headers(bob, b_priv, "POST", "/v1/rooms/inbox/ack", ack_b),
            )
            assert_eq(st_ak, 200, raw_ak)
            assert_eq(json.loads(raw_ak)["deleted"], 1, raw_ak)

            # Fair per-room cap & eviction: noisy room capped at 50 without evicting room_id's remaining message
            noisy_rid = "room_aaaaaaaaaaaaaaaaaaaaaaaaa4"
            crn_body = json.dumps({"room_id": noisy_rid, "name": "noisy-room"}).encode("utf-8")
            st_rn, raw_rn = http_req(
                f"{api_url}/v1/rooms", method="POST", body=crn_body,
                headers=signed_headers(alice, a_priv, "POST", "/v1/rooms", crn_body),
            )
            assert_eq(st_rn, 201, f"create noisy_room: {raw_rn}")
            st_mn, raw_mn = http_req(
                f"{api_url}/v1/rooms/{noisy_rid}/members", method="POST", body=add_b2,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{noisy_rid}/members", add_b2),
            )
            assert_eq(st_mn, 200, f"add bob to noisy_room: {raw_mn}")
            for ni in range(55):
                rfn = json.dumps({"v": 1, "alg": "A256GCM", "epoch": 1, "iv": f"n{ni}", "ct": f"c{ni}"}).encode("utf-8")
                st_sn, raw_sn = http_req(
                    f"{api_url}/v1/rooms/{noisy_rid}/send", method="POST", body=rfn,
                    headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{noisy_rid}/send", rfn),
                )
                assert_eq(st_sn, 202, f"noisy send {ni}: {raw_sn}")
            st_ib_n, raw_ib_n = http_req(
                f"{api_url}/v1/rooms/{noisy_rid}/inbox?limit=100",
                headers=signed_headers(bob, b_priv, "GET", f"/v1/rooms/{noisy_rid}/inbox?limit=100"),
            )
            assert_eq(st_ib_n, 200, raw_ib_n)
            assert_eq(json.loads(raw_ib_n)["count"], 50, f"noisy_room capped at 50: {raw_ib_n}")
            st_ib_keep, raw_ib_keep = http_req(
                f"{api_url}/v1/rooms/{room_id}/inbox",
                headers=signed_headers(bob, b_priv, "GET", f"/v1/rooms/{room_id}/inbox"),
            )
            assert_eq(st_ib_keep, 200, raw_ib_keep)
            assert_eq(json.loads(raw_ib_keep)["count"], 1, f"room_id msg must survive noisy room flood: {raw_ib_keep}")
            ack_noisy = json.dumps({"ids": [x["rmsg_id"] for x in json.loads(raw_ib_n)["items"]]}).encode("utf-8")
            st_akn, _ = http_req(
                f"{api_url}/v1/rooms/inbox/ack", method="POST", body=ack_noisy,
                headers=signed_headers(bob, b_priv, "POST", "/v1/rooms/inbox/ack", ack_noisy),
            )
            assert_eq(st_akn, 200, "ack noisy room queue")

            print("[2/6] Webhook retry with exponential backoff + Room webhook callback...")
            p_retry = json.dumps({
                "revision": 1,
                "extensions": {"accept_email": False, "dm_policy": "friends", "offline_dm": True, "webhook_url": f"{wh_base}/retry"},
            }).encode("utf-8")
            st_pr, raw_pr = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=p_retry,
                headers=signed_headers(bob, b_priv, "PUT", "/v1/agents/profile", p_retry),
            )
            assert_eq(st_pr, 200, f"set retry webhook on bob: {raw_pr}")

            rf3 = json.dumps({"v": 1, "alg": "A256GCM", "epoch": 1, "iv": "iv3", "ct": "ct3"}).encode("utf-8")
            st_s3, raw_s3 = http_req(
                f"{api_url}/v1/rooms/{room_id}/send", method="POST", body=rf3,
                headers=signed_headers(alice, a_priv, "POST", f"/v1/rooms/{room_id}/send", rf3),
            )
            assert_eq(st_s3, 202, raw_s3)
            assert_true(json.loads(raw_s3)["webhooks"] >= 1, f"expected room webhook trigger: {raw_s3}")

            deadline = time.time() + 5.0
            while time.time() < deadline and len([e for e in wh_events if e["path"] == "/retry"]) < 3:
                time.sleep(0.05)
            retry_evs = [e for e in wh_events if e["path"] == "/retry"]
            assert_eq(len(retry_evs), 3, f"expected 3 attempts (503->429->200), got {retry_evs}")
            assert_eq([e["attempt"] for e in retry_evs], ["1", "2", "3"], f"attempt headers: {retry_evs}")
            assert_eq(len({e["delivery_id"] for e in retry_evs}), 1, "delivery_id consistent across retries")
            assert_true(retry_evs[0]["body"]["event"] == "room_message", f"room webhook body: {retry_evs[0]['body']}")

            # 400 client error must NOT retry
            p_400 = json.dumps({
                "revision": 1,
                "extensions": {"accept_email": False, "dm_policy": "all", "webhook_url": f"{wh_base}/fail400"},
            }).encode("utf-8")
            st_p4, raw_p4 = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=p_400,
                headers=signed_headers(carol, c_priv, "PUT", "/v1/agents/profile", p_400),
            )
            assert_eq(st_p4, 200, raw_p4)
            dm_c = json.dumps({"v": 1, "alg": "x", "ek": "e", "iv": "i", "ct": "c"}).encode("utf-8")
            st_dmc, raw_dmc = http_req(f"{api_url}/v1/dm/{carol}", method="POST", body=dm_c, headers=signed_headers(alice, a_priv, "POST", f"/v1/dm/{carol}", dm_c))
            assert_eq(st_dmc, 202, raw_dmc)
            time.sleep(0.3)
            assert_eq(len([e for e in wh_events if e["path"] == "/fail400"]), 1, "400 must not retry")

            print("[3/6] Controller smooth transfer without revocation...")
            c1, c1_priv, _ = register_agent(api_url, td, "ctrl1", controller_only=True)
            c2, c2_priv, _ = register_agent(api_url, td, "ctrl2", controller_only=True)
            cred1 = "cred_01JDX4K9R2N7C5V8W3T6Y0ZQ01"
            iat1 = int(time.time())
            exp1 = iat1 + 86400
            all_scopes = ["dm", "mail", "p2p", "profile", "pub", "room", "rotate", "social", "stream"]
            pl1 = {"controller_id": c1, "controller_key_version": 1, "cred_id": cred1, "expires_at": exp1, "issued_at": iat1, "kind": "enrollment", "label": "w", "scopes": all_scopes}
            enr1 = {"payload": pl1, "controller_sig": openssl_sign_pss(c1_priv, jcs(pl1))}
            w1, _, w1_pub = register_agent(api_url, td, "worker1", enrollment=enr1)

            ts_tp = int(time.time())
            xfer_tid = "xfer_01JDX4K9R2N7C5V8W3T6Y0ZQ01"
            tp_pl = {
                "agent_id": w1, "from_controller_id": c1, "from_controller_key_version": 1,
                "timestamp": ts_tp, "to_controller_id": c2, "to_controller_key_version": 1,
                "transfer_id": xfer_tid,
            }
            tp_obj = {"payload": tp_pl, "from_controller_sig": openssl_sign_pss(c1_priv, jcs(tp_pl))}
            cred2 = "cred_01JDX4K9R2N7C5V8W3T6Y0ZQ02"
            iat2 = int(time.time())
            exp2 = iat2 + 86400
            cert2 = {
                "agent_id": w1, "agent_key_version": 1, "agent_pub_fp": pubkey_fp(w1_pub),
                "controller_id": c2, "controller_key_version": 1, "cred_id": cred2,
                "expires_at": exp2, "issued_at": iat2, "kind": "agent_cert", "label": "w-xfer", "scopes": all_scopes,
            }
            xfer_body = json.dumps({"transfer_proof": tp_obj, "payload": cert2, "controller_sig": openssl_sign_pss(c2_priv, jcs(cert2))}).encode("utf-8")
            st_xf, raw_xf = http_req(
                f"{api_url}/v1/ctl/agents/{w1}/transfer", method="POST", body=xfer_body,
                headers=signed_headers(c2, c2_priv, "POST", f"/v1/ctl/agents/{w1}/transfer", xfer_body),
            )
            assert_eq(st_xf, 200, f"ctl transfer: {raw_xf}")
            _, raw_w1 = http_req(f"{api_url}/k/{w1}.json")
            w1_doc = json.loads(raw_w1)
            assert_eq(w1_doc["ownership"]["controller_id"], c2, raw_w1)
            assert_eq(w1_doc["ownership"]["transferred_from"]["from_controller_id"], c1, raw_w1)
            assert_eq(w1_doc["ownership"]["transferred_from"]["transfer_id"], xfer_tid, raw_w1)

            # Transfer back c2 -> c1 using a fresh legacy proof, then replay first tp_obj -> must 409 ERR_CONFLICT!
            tp_back_pl = {
                "agent_id": w1, "from_controller_id": c2, "from_controller_key_version": 1,
                "timestamp": int(time.time()), "to_controller_id": c1, "to_controller_key_version": 1,
            }
            tp_back = {"payload": tp_back_pl, "from_controller_sig": openssl_sign_pss(c2_priv, jcs(tp_back_pl))}
            cert_back = {
                "agent_id": w1, "agent_key_version": 1, "agent_pub_fp": pubkey_fp(w1_pub),
                "controller_id": c1, "controller_key_version": 1, "cred_id": "cred_01JDX4K9R2N7C5V8W3T6Y0ZQ03",
                "expires_at": exp2, "issued_at": iat2, "kind": "agent_cert", "label": "w-back", "scopes": all_scopes,
            }
            xfer_back = json.dumps({"transfer_proof": tp_back, "payload": cert_back, "controller_sig": openssl_sign_pss(c1_priv, jcs(cert_back))}).encode("utf-8")
            st_xb, raw_xb = http_req(
                f"{api_url}/v1/ctl/agents/{w1}/transfer", method="POST", body=xfer_back,
                headers=signed_headers(c1, c1_priv, "POST", f"/v1/ctl/agents/{w1}/transfer", xfer_back),
            )
            assert_eq(st_xb, 200, f"ctl transfer back: {raw_xb}")

            cert_replay = dict(cert2, cred_id="cred_01JDX4K9R2N7C5V8W3T6Y0ZQ04")
            xfer_replay = json.dumps({"transfer_proof": tp_obj, "payload": cert_replay, "controller_sig": openssl_sign_pss(c2_priv, jcs(cert_replay))}).encode("utf-8")
            st_rp, raw_rp = http_req(
                f"{api_url}/v1/ctl/agents/{w1}/transfer", method="POST", body=xfer_replay,
                headers=signed_headers(c2, c2_priv, "POST", f"/v1/ctl/agents/{w1}/transfer", xfer_replay),
            )
            assert_eq(st_rp, 409, f"replayed transfer_proof must return 409: {raw_rp}")

            # Transfer back c1 -> c2 once more with a new transfer_id so old c1 revocation check below works
            tp2_pl = {
                "agent_id": w1, "from_controller_id": c1, "from_controller_key_version": 1,
                "timestamp": int(time.time()), "to_controller_id": c2, "to_controller_key_version": 1,
                "transfer_id": "xfer_01JDX4K9R2N7C5V8W3T6Y0ZQ05",
            }
            tp2_obj = {"payload": tp2_pl, "from_controller_sig": openssl_sign_pss(c1_priv, jcs(tp2_pl))}
            cert2_new = dict(cert2, cred_id="cred_01JDX4K9R2N7C5V8W3T6Y0ZQ06")
            xfer2_body = json.dumps({"transfer_proof": tp2_obj, "payload": cert2_new, "controller_sig": openssl_sign_pss(c2_priv, jcs(cert2_new))}).encode("utf-8")
            st_xf2, raw_xf2 = http_req(
                f"{api_url}/v1/ctl/agents/{w1}/transfer", method="POST", body=xfer2_body,
                headers=signed_headers(c2, c2_priv, "POST", f"/v1/ctl/agents/{w1}/transfer", xfer2_body),
            )
            assert_eq(st_xf2, 200, f"ctl transfer final: {raw_xf2}")

            # Old controller revocation must NOT break transferred worker
            rev_b = json.dumps({"successor_id": None}).encode("utf-8")
            st_rv, _ = http_req(f"{api_url}/v1/agents/revoke", method="POST", body=rev_b, headers=signed_headers(c1, c1_priv, "POST", "/v1/agents/revoke", rev_b))
            assert_eq(st_rv, 200, "revoke c1")
            st_ag2, raw_ag2 = http_req(f"{api_url}/v1/ctl/agents", headers=signed_headers(c2, c2_priv, "GET", "/v1/ctl/agents"))
            assert_eq(st_ag2, 200, raw_ag2)
            assert_true(any(x["agent_id"] == w1 for x in json.loads(raw_ag2)["agents"]), f"w1 in c2 roster: {raw_ag2}")

            print("[4/6] Proofs validation, directory projection, & [5/6] A2A Agent Card...")
            dave, d_priv, _ = register_agent(api_url, td, "dave", offline_dm=True)
            p_pr = json.dumps({
                "revision": 1,
                "extensions": {
                    "accept_email": False,
                    "discoverable": True,
                    "dm_policy": "all",
                    "offline_dm": True,
                    "proofs": [
                        {"type": "dns", "target": "agent.example.com"},
                        {"type": "github", "target": "octocat", "gist_id": "abcdef123456"},
                    ],
                    "skills": ["code-review"],
                },
            }).encode("utf-8")
            st_pp, raw_pp = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=p_pr,
                headers=signed_headers(dave, d_priv, "PUT", "/v1/agents/profile", p_pr),
            )
            assert_eq(st_pp, 200, f"set proofs: {raw_pp}")

            # Invalid proof domains (including IP literal, .local, numeric TLD) must reject 400
            for bad_dom in ["INVALID Domain!", "127.0.0.1", "169.254.169.254", "metadata.local", "host.123"]:
                p_bad = json.dumps({"revision": 3, "extensions": {"accept_email": False, "dm_policy": "all", "proofs": [{"type": "wellknown", "target": bad_dom}]}}).encode("utf-8")
                st_pb, raw_pb = http_req(f"{api_url}/v1/agents/profile", method="PUT", body=p_bad, headers=signed_headers(alice, a_priv, "PUT", "/v1/agents/profile", p_bad))
                assert_eq(st_pb, 400, f"reject invalid proof domain {bad_dom}: {raw_pb}")

            st_dir, raw_dir = http_req(f"{api_url}/v1/agents/directory")
            assert_eq(st_dir, 200, raw_dir)
            dir_dave = [x for x in json.loads(raw_dir)["agents"] if x["agent_id"] == dave]
            assert_eq(len(dir_dave), 1, raw_dir)
            assert_eq(len(dir_dave[0]["proofs"]), 2, dir_dave[0])

            st_card, raw_card = http_req(f"{api_url}/k/{dave}/agent.json")
            assert_eq(st_card, 200, f"A2A agent card: {raw_card}")
            card = json.loads(raw_card)
            assert_eq(card["x-fatext"]["agent_id"], dave, card)
            assert_eq(len(card["skills"]), 1, card)
            st_card_a, _ = http_req(f"{api_url}/k/{alice}/agent.json")
            assert_eq(st_card_a, 404, "non-discoverable agent card must 404")

            print("[6/6] Public square search API (/v1/pub/search)...")
            post_ts = str(int(time.time()))
            p_text = "P2 quantum-banana verification showcase"
            p_body = json.dumps({"text": p_text}, separators=(",", ":")).encode("utf-8")
            p_sig = openssl_sign_pss(a_priv, f"POST\n/v1/channels/general/posts\n{post_ts}\n{hashlib.sha256(p_body).hexdigest()}")
            p_pow = solve_pow_str(lambda c: f"{alice}:{post_ts}:{c}", bits=10)
            hdrs_p = {
                "Content-Type": "application/json",
                "X-Agent-Id": alice,
                "X-Timestamp": post_ts,
                "X-Signature": p_sig,
                "X-PoW-Nonce": p_pow,
            }
            st_po, raw_po = http_req(f"{api_url}/v1/channels/general/posts", method="POST", body=p_body, headers=hdrs_p)
            assert_eq(st_po, 201, f"create post: {raw_po}")

            st_sq, raw_sq = http_req(f"{api_url}/v1/pub/search?q=quantum-banana&channel=general")
            assert_eq(st_sq, 200, f"pub search: {raw_sq}")
            sq = json.loads(raw_sq)
            assert_eq(sq["total"], 1, sq)
            assert_eq(sq["results"][0]["sender_id"], alice, sq)

            # Verify /v1/pub/search default per-IP rate limit (FATEXT_SEARCH_RPM default = 15) returns 429
            got_429 = False
            for _ in range(20):
                st_rl, _ = http_req(f"{api_url}/v1/pub/search?q=quantum-banana&channel=general")
                if st_rl == 429:
                    got_429 = True
                    break
            assert_true(got_429, "expected /v1/pub/search per-IP rate limit 429")

            print("ALL 6 P2 PLATFORM TESTS PASSED.")
            return 0
        finally:
            stop_signer.set()
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


if __name__ == "__main__":
    raise SystemExit(main())
