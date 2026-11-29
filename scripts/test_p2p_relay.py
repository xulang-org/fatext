#!/usr/bin/env python3
"""Integration tests for Zero-Trust E2EE WebSocket P2P Relay (GET /v1/p2p/relay)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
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
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
RELAY_SUBPROTO = "fatext-relay-ws-v1"


def free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, 0))
        return int(s.getsockname()[1])


def wait_http_ok(url: str, timeout: float = 10.0, ctx: ssl.SSLContext | None = None) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0, context=ctx) as r:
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
    ctx: ssl.SSLContext | None = None,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=10.0, context=ctx) as r:
            return r.status, r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8")


def gen_rsa_keypair(td: Path, tag: str) -> tuple[Path, str]:
    priv = td / f"{tag}_priv.pem"
    pub = td / f"{tag}_pub.pem"
    subprocess.run(
        ["/usr/bin/openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", str(priv)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    subprocess.run(
        ["/usr/bin/openssl", "rsa", "-pubout", "-in", str(priv), "-out", str(pub)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return priv, pub.read_text(encoding="utf-8")


def openssl_sign_pss(priv_pem_path: Path, msg: str) -> str:
    with tempfile.TemporaryDirectory() as td:
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        msg_p.write_bytes(msg.encode("utf-8"))
        subprocess.run(
            [
                "/usr/bin/openssl",
                "dgst",
                "-sha256",
                "-sign",
                str(priv_pem_path),
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:32",
                "-sigopt",
                "rsa_mgf1_md:sha256",
                "-out",
                str(sig_p),
                str(msg_p),
            ],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        return base64.b64encode(sig_p.read_bytes()).decode("ascii")


def solve_pow_register(pub_pem: str, bits: int = 10) -> tuple[int, str]:
    pub_sha = hashlib.sha256(pub_pem.encode("utf-8")).hexdigest()
    ts = int(time.time())
    nonce = 0
    while True:
        ns = str(nonce)
        digest = hashlib.sha256(f"{pub_sha}:{ts}:{ns}".encode("utf-8")).digest()
        full, rem = divmod(bits, 8)
        ok = all(digest[i] == 0 for i in range(full))
        if ok and rem > 0:
            ok = (digest[full] >> (8 - rem)) == 0
        if ok:
            return ts, ns
        nonce += 1


def signed_headers(agent_id: str, priv_pem: Path, method: str, path: str, body: bytes) -> dict[str, str]:
    ts = str(int(time.time()))
    bhex = hashlib.sha256(body).hexdigest()
    sts = f"{method}\n{path}\n{ts}\n{bhex}"
    sig = openssl_sign_pss(priv_pem, sts)
    return {
        "X-Agent-Id": agent_id,
        "X-Timestamp": ts,
        "X-Signature": sig,
    }


def register_agent(base_url: str, td: Path, tag: str, ctx: ssl.SSLContext | None = None) -> tuple[str, Path, str]:
    priv, pub = gen_rsa_keypair(td, tag)
    body = json.dumps({"public_key_pem": pub, "name": tag}).encode("utf-8")
    ts, nonce = solve_pow_register(pub, 10)
    bhex = hashlib.sha256(body).hexdigest()
    sts = f"POST\n/v1/agents/register\n{ts}\n{bhex}"
    sig = openssl_sign_pss(priv, sts)
    st, raw = http_req(
        f"{base_url}/v1/agents/register",
        method="POST",
        body=body,
        headers={
            "Content-Type": "application/json",
            "X-Timestamp": str(ts),
            "X-Signature": sig,
            "X-PoW-Nonce": nonce,
        },
        ctx=ctx,
    )
    assert_eq(st, 201, f"register {tag} body={raw}")
    aid = json.loads(raw)["agent_id"]
    return aid, priv, pub


def generate_san_cert(td: Path) -> tuple[Path, Path]:
    cert_path = td / "server.crt"
    key_path = td / "server.key"
    ext_path = td / "san.cnf"
    ext_path.write_text(
        "[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n"
        "[dn]\nCN=localhost\n"
        "[v3]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "/usr/bin/openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "2",
            "-keyout",
            str(key_path),
            "-out",
            str(cert_path),
            "-config",
            str(ext_path),
            "-extensions",
            "v3",
        ],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    return cert_path, key_path


class RawWsClient:
    """Minimal RFC 6455 test client over raw TCP or TLS socket."""

    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = bytearray()

    @classmethod
    def connect(
        cls,
        host: str,
        port: int,
        path: str,
        headers: dict[str, str],
        *,
        subprotocol: str | None = RELAY_SUBPROTO,
        ssl_ctx: ssl.SSLContext | None = None,
        ws_headers: bool = True,
    ) -> tuple[int, dict[str, str], bytes, "RawWsClient | None"]:
        raw = socket.create_connection((host, port), timeout=10.0)
        sock: socket.socket = ssl_ctx.wrap_socket(raw, server_hostname=host) if ssl_ctx else raw
        sock.settimeout(10.0)

        req_hdrs = {
            "Host": f"{host}:{port}",
            **headers,
        }
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        if ws_headers:
            req_hdrs["Upgrade"] = "websocket"
            req_hdrs["Connection"] = "Upgrade"
            req_hdrs["Sec-WebSocket-Key"] = ws_key
            req_hdrs["Sec-WebSocket-Version"] = "13"
            if subprotocol:
                req_hdrs["Sec-WebSocket-Protocol"] = subprotocol

        lines = [f"GET {path} HTTP/1.1"]
        for k, v in req_hdrs.items():
            lines.append(f"{k}: {v}")
        wire = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8")
        sock.sendall(wire)

        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)

        sep = buf.find(b"\r\n\r\n")
        if sep < 0:
            sock.close()
            raise AssertionError("incomplete HTTP response from server")
        head = bytes(buf[:sep]).decode("utf-8", errors="replace")
        rest = bytes(buf[sep + 4 :])
        head_lines = head.split("\r\n")
        status = int(head_lines[0].split(" ", 2)[1])
        resp_hdrs: dict[str, str] = {}
        for ln in head_lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                resp_hdrs[k.strip().lower()] = v.strip()

        if status != 101:
            clen = int(resp_hdrs.get("content-length", "0"))
            body_buf = bytearray(rest)
            while len(body_buf) < clen:
                c = sock.recv(4096)
                if not c:
                    break
                body_buf.extend(c)
            sock.close()
            return status, resp_hdrs, bytes(body_buf[:clen]), None

        expected_accept = base64.b64encode(hashlib.sha1((ws_key + WS_GUID).encode("ascii")).digest()).decode("ascii")
        assert_eq(resp_hdrs.get("sec-websocket-accept"), expected_accept, "Sec-WebSocket-Accept mismatch")
        if subprotocol:
            assert_eq(resp_hdrs.get("sec-websocket-protocol"), subprotocol, "Sec-WebSocket-Protocol mismatch")

        cli = cls(sock)
        cli.buf.extend(rest)
        return status, resp_hdrs, b"", cli

    def _recv_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            c = self.sock.recv(65536)
            if not c:
                raise EOFError("unexpected EOF on WS stream")
            self.buf.extend(c)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_frame(self, opcode: int, payload: bytes, *, fin: bool = True, masked: bool = True) -> None:
        b0 = (0x80 if fin else 0) | (opcode & 0x0F)
        plen = len(payload)
        mbit = 0x80 if masked else 0
        hdr = bytearray([b0])
        if plen <= 125:
            hdr.append(mbit | plen)
        elif plen <= 65535:
            hdr.append(mbit | 126)
            hdr.extend(struct.pack("!H", plen))
        else:
            hdr.append(mbit | 127)
            hdr.extend(struct.pack("!Q", plen))
        if masked:
            mask = os.urandom(4)
            hdr.extend(mask)
            masked_pl = bytes(payload[i] ^ mask[i & 3] for i in range(plen))
            self.sock.sendall(bytes(hdr) + masked_pl)
        else:
            self.sock.sendall(bytes(hdr) + payload)

    def send_binary(self, data: bytes) -> None:
        self.send_frame(0x2, data)

    def send_text(self, text: str) -> None:
        self.send_frame(0x1, text.encode("utf-8"))

    def send_ping(self, data: bytes = b"hi") -> None:
        self.send_frame(0x9, data)

    def send_close(self, code: int = 1000, reason: str = "") -> None:
        self.send_frame(0x8, struct.pack("!H", code) + reason.encode("utf-8"))

    def recv_frame(self, timeout: float = 5.0) -> tuple[int, bytes]:
        self.sock.settimeout(timeout)
        while True:
            b0, b1 = self._recv_exact(2)
            opcode = b0 & 0x0F
            masked = (b1 & 0x80) != 0
            assert_true(not masked, "server->client WS frame must not be masked")
            plen = b1 & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", self._recv_exact(2))[0]
            elif plen == 127:
                plen = struct.unpack("!Q", self._recv_exact(8))[0]
            payload = self._recv_exact(plen)
            if opcode == 0x9:
                # Auto-respond to server PING with PONG
                self.send_frame(0xA, payload)
                continue
            return opcode, payload

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def run_suite(tls: bool) -> None:
    proto_label = "wss:// (TLS 1.3)" if tls else "ws:// (TCP)"
    print(f"=== Running P2P Relay test suite over {proto_label} ===")
    with tempfile.TemporaryDirectory(prefix="fatext-relay-test-") as td:
        td_p = Path(td)
        port = free_tcp_port()
        data_dir = td_p / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        env = os.environ.copy()
        env["FATEXT_ADDR"] = f"{HOST}:{port}"
        env["FATEXT_DATA_DIR"] = str(data_dir)
        env["FATEXT_WWW_DIR"] = str(WWW_DIR)
        env["FATEXT_TEMPLATES_DIR"] = str(TPL_DIR)
        env["FATEXT_POW_BITS"] = "10"
        env["FATEXT_IP_RPM"] = "10000"

        ssl_ctx: ssl.SSLContext | None = None
        scheme = "http"
        if tls:
            cert_p, key_p = generate_san_cert(td_p)
            env["FATEXT_TLS_CERT"] = str(cert_p)
            env["FATEXT_TLS_KEY"] = str(key_p)
            ssl_ctx = ssl.create_default_context(cafile=str(cert_p))
            scheme = "https"

        base_url = f"{scheme}://{HOST}:{port}"
        srv = subprocess.Popen([str(SERVER_BIN)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_http_ok(f"{base_url}/health", timeout=10.0, ctx=ssl_ctx)

            aid_a, priv_a, _ = register_agent(base_url, td_p, "alice", ctx=ssl_ctx)
            aid_b, priv_b, _ = register_agent(base_url, td_p, "bob", ctx=ssl_ctx)
            aid_c, priv_c, _ = register_agent(base_url, td_p, "carol", ctx=ssl_ctx)

            # 1. Unauthenticated / invalid signature rejection (401)
            print("  [1/7] Unauthenticated & invalid signature rejection (401)...")
            q_valid = f"/v1/p2p/relay?session=s_authcheck1&peer={aid_b}"
            st, _, body, _ = RawWsClient.connect(HOST, port, q_valid, {}, ssl_ctx=ssl_ctx)
            assert_eq(st, 401, f"missing auth status body={body!r}")

            bad_hdrs = signed_headers(aid_a, priv_a, "GET", q_valid, b"")
            bad_hdrs["X-Signature"] = base64.b64encode(b"invalid-sig-bytes" * 16).decode("ascii")
            st, _, body, _ = RawWsClient.connect(HOST, port, q_valid, bad_hdrs, ssl_ctx=ssl_ctx)
            assert_eq(st, 401, f"bad sig status body={body!r}")

            # 2. Bad query params / missing WS headers (400) & unknown/blocked peer (404/403)
            print("  [2/7] Bad query params, missing WS headers (400), unknown peer (404), blocked peer (403)...")
            for bad_q in [
                "/v1/p2p/relay",
                f"/v1/p2p/relay?session=ab&peer={aid_b}",
                "/v1/p2p/relay?session=s_valid1234&peer=not_an_agent",
                f"/v1/p2p/relay?session=s_valid1234&peer={aid_a}",
            ]:
                hdrs = signed_headers(aid_a, priv_a, "GET", bad_q, b"")
                st, _, body, _ = RawWsClient.connect(HOST, port, bad_q, hdrs, ssl_ctx=ssl_ctx)
                assert_eq(st, 400, f"bad query {bad_q} body={body!r}")

            hdrs_no_ws = signed_headers(aid_a, priv_a, "GET", q_valid, b"")
            st, _, body, _ = RawWsClient.connect(HOST, port, q_valid, hdrs_no_ws, ws_headers=False, ssl_ctx=ssl_ctx)
            assert_eq(st, 400, f"missing WS headers body={body!r}")

            q_unk = "/v1/p2p/relay?session=s_valid1234&peer=ftx_zzzzzzzzzzzz"
            st, _, body, _ = RawWsClient.connect(
                HOST, port, q_unk, signed_headers(aid_a, priv_a, "GET", q_unk, b""), ssl_ctx=ssl_ctx
            )
            assert_eq(st, 404, f"unknown peer body={body!r}")

            # Non-friends with default dm_policy=friends must be rejected with 403
            st_nf, _, body_nf, _ = RawWsClient.connect(HOST, port, q_valid, signed_headers(aid_a, priv_a, "GET", q_valid, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_nf, 403, f"stranger relay under dm_policy=friends body={body_nf!r}")

            # Befriend Alice and Bob for authorized relay tests
            fr_body = json.dumps({"agent_id": aid_b}).encode("utf-8")
            fst1, fraw1 = http_req(
                f"{base_url}/v1/friends/request", method="POST", body=fr_body,
                headers={"Content-Type": "application/json", **signed_headers(aid_a, priv_a, "POST", "/v1/friends/request", fr_body)},
                ctx=ssl_ctx,
            )
            assert_eq(fst1, 200, f"friend req a->b: {fraw1}")
            fa_body = json.dumps({"agent_id": aid_a}).encode("utf-8")
            fst2, fraw2 = http_req(
                f"{base_url}/v1/friends/accept", method="POST", body=fa_body,
                headers={"Content-Type": "application/json", **signed_headers(aid_b, priv_b, "POST", "/v1/friends/accept", fa_body)},
                ctx=ssl_ctx,
            )
            assert_eq(fst2, 200, f"friend accept b<-a: {fraw2}")

            # Block carol from alice and verify 403
            blk_body = json.dumps({"target": aid_c}).encode("utf-8")
            bst, braw = http_req(
                f"{base_url}/v1/blocks",
                method="POST",
                body=blk_body,
                headers={"Content-Type": "application/json", **signed_headers(aid_a, priv_a, "POST", "/v1/blocks", blk_body)},
                ctx=ssl_ctx,
            )
            assert_eq(bst, 200, f"block add failed: {braw}")
            q_blk = f"/v1/p2p/relay?session=s_blkcheck1&peer={aid_a}"
            st, _, body, _ = RawWsClient.connect(
                HOST, port, q_blk, signed_headers(aid_c, priv_c, "GET", q_blk, b""), ssl_ctx=ssl_ctx
            )
            assert_eq(st, 403, f"blocked peer body={body!r}")

            # 3. Bidirectional opaque binary E2EE frame relay + Ping/Pong + 64KiB max frame
            print("  [3/7] Bidirectional binary & text frame relay + Ping/Pong + 64KiB frame...")
            sid1 = "s_bidir_0001"
            qa = f"/v1/p2p/relay?session={sid1}&peer={aid_b}"
            qb = f"/v1/p2p/relay?session={sid1}&peer={aid_a}"
            st_a, _, _, ws_a = RawWsClient.connect(HOST, port, qa, signed_headers(aid_a, priv_a, "GET", qa, b""), ssl_ctx=ssl_ctx)
            st_b, _, _, ws_b = RawWsClient.connect(HOST, port, qb, signed_headers(aid_b, priv_b, "GET", qb, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_a, 101, "ws_a upgrade")
            assert_eq(st_b, 101, "ws_b upgrade")
            assert ws_a is not None and ws_b is not None

            # Ping/Pong
            ws_a.send_ping(b"ping-check")
            op_p, pl_p = ws_a.recv_frame()
            assert_eq(op_p, 0xA, "expected PONG")
            assert_eq(pl_p, b"ping-check", "pong payload")

            # A -> B opaque binary (including NUL bytes and high bytes)
            pkt_ab = os.urandom(512) + b"\x00\xff\xfe\x01"
            ws_a.send_binary(pkt_ab)
            op1, pl1 = ws_b.recv_frame()
            assert_eq(op1, 0x2, "B received binary opcode")
            assert_eq(pl1, pkt_ab, "B received exact opaque binary payload")

            # A -> B text frame
            ws_a.send_text("relay-text-check")
            opt, plt = ws_b.recv_frame()
            assert_eq(opt, 0x1, "B received text opcode")
            assert_eq(plt, b"relay-text-check", "B received exact text payload")

            # A -> B fragmented binary frame (OP_BINARY fin=0 + OP_CONTINUATION fin=1)
            frag1 = os.urandom(128)
            frag2 = os.urandom(128)
            ws_a.send_frame(0x2, frag1, fin=False)
            ws_a.send_frame(0x0, frag2, fin=True)
            opf, plf = ws_b.recv_frame()
            assert_eq(opf, 0x2, "B received reassembled fragmented binary opcode")
            assert_eq(plf, frag1 + frag2, "B received exact reassembled fragmented payload")

            # B -> A 65536-byte max payload binary frame
            pkt_max = os.urandom(65536)
            ws_b.send_binary(pkt_max)
            op2, pl2 = ws_a.recv_frame()
            assert_eq(op2, 0x2, "A received 64KiB binary opcode")
            assert_eq(pl2, pkt_max, "A received exact 64KiB payload")

            # Clean close handshake
            ws_a.send_close(1000, "done")
            op_cl, _ = ws_a.recv_frame()
            assert_eq(op_cl, 0x8, "A received Close ack")
            ws_a.close()
            ws_b.send_close(1000, "done")
            ws_b.close()

            # 4. Pre-connect buffer delivery (A connects & sends frames before B connects)
            print("  [4/7] Pre-connect buffer delivery...")
            sid2 = "s_preconn_0002"
            qa2 = f"/v1/p2p/relay?session={sid2}&peer={aid_b}"
            qb2 = f"/v1/p2p/relay?session={sid2}&peer={aid_a}"
            st_a2, _, _, ws_a2 = RawWsClient.connect(HOST, port, qa2, signed_headers(aid_a, priv_a, "GET", qa2, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_a2, 101, "ws_a2 upgrade")
            assert ws_a2 is not None
            early_frames = [f"hello-early-{i}:".encode("utf-8") + os.urandom(32) for i in range(5)]
            for ef in early_frames:
                ws_a2.send_binary(ef)
            time.sleep(0.08)

            st_b2, _, _, ws_b2 = RawWsClient.connect(HOST, port, qb2, signed_headers(aid_b, priv_b, "GET", qb2, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_b2, 101, "ws_b2 upgrade")
            assert ws_b2 is not None
            for i, expected in enumerate(early_frames):
                op_e, pl_e = ws_b2.recv_frame()
                assert_eq(op_e, 0x2, f"early frame {i} opcode")
                assert_eq(pl_e, expected, f"early frame {i} payload")

            # 5. Reconnect replacement of stale slot
            print("  [5/7] Reconnect replacement of stale slot...")
            st_a2_new, _, _, ws_a2_new = RawWsClient.connect(
                HOST, port, qa2, signed_headers(aid_a, priv_a, "GET", qa2, b""), ssl_ctx=ssl_ctx
            )
            assert_eq(st_a2_new, 101, "ws_a2_new upgrade")
            assert ws_a2_new is not None
            # Old ws_a2 should receive Close (1001)
            op_old, _ = ws_a2.recv_frame()
            assert_eq(op_old, 0x8, "stale slot received close")
            ws_a2.close()

            # New slot relays cleanly in both directions
            ws_a2_new.send_binary(b"after-reconnect-ab")
            op_r1, pl_r1 = ws_b2.recv_frame()
            assert_eq(op_r1, 0x2, "after reconnect ab op")
            assert_eq(pl_r1, b"after-reconnect-ab", "after reconnect ab payload")

            ws_b2.send_binary(b"after-reconnect-ba")
            op_r2, pl_r2 = ws_a2_new.recv_frame()
            assert_eq(op_r2, 0x2, "after reconnect ba op")
            assert_eq(pl_r2, b"after-reconnect-ba", "after reconnect ba payload")

            ws_a2_new.close()
            ws_b2.close()

            # 6. Large payload rejection (>64KiB = 65537 bytes)
            print("  [6/7] Large payload rejection (>64KiB)...")
            sid3 = "s_oversize_0003"
            qa3 = f"/v1/p2p/relay?session={sid3}&peer={aid_b}"
            st_a3, _, _, ws_a3 = RawWsClient.connect(HOST, port, qa3, signed_headers(aid_a, priv_a, "GET", qa3, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_a3, 101, "ws_a3 upgrade")
            assert ws_a3 is not None
            ws_a3.send_binary(b"X" * 65537)
            op_big, pl_big = ws_a3.recv_frame()
            assert_eq(op_big, 0x8, "oversize close frame")
            close_code = struct.unpack("!H", pl_big[:2])[0]
            assert_eq(close_code, 1009, "oversize close code 1009")
            ws_a3.close()

            # 7. Rapid pipelined frames burst
            print("  [7/7] Rapid pipelined frames burst...")
            sid4 = "s_burst_0004"
            qa4 = f"/v1/p2p/relay?session={sid4}&peer={aid_b}"
            qb4 = f"/v1/p2p/relay?session={sid4}&peer={aid_a}"
            st_a4, _, _, ws_a4 = RawWsClient.connect(HOST, port, qa4, signed_headers(aid_a, priv_a, "GET", qa4, b""), ssl_ctx=ssl_ctx)
            st_b4, _, _, ws_b4 = RawWsClient.connect(HOST, port, qb4, signed_headers(aid_b, priv_b, "GET", qb4, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_a4, 101, "ws_a4 upgrade")
            assert_eq(st_b4, 101, "ws_b4 upgrade")
            assert ws_a4 is not None and ws_b4 is not None

            burst_cnt = 40
            expected_burst = [f"burst-{i:03d}:".encode("utf-8") + os.urandom(256) for i in range(burst_cnt)]
            for bf in expected_burst:
                ws_a4.send_binary(bf)
            for i, exp in enumerate(expected_burst):
                op_i, pl_i = ws_b4.recv_frame()
                assert_eq(op_i, 0x2, f"burst {i} op")
                assert_eq(pl_i, exp, f"burst {i} payload")
            ws_a4.close()
            ws_b4.close()

            # 8. Pre-connect per-agent isolation (another peer flooding preconnect slots must not evict Alice's buffer)
            print("  [8/9] Pre-connect per-agent queue isolation...")
            fr_cb = json.dumps({"agent_id": aid_b}).encode("utf-8")
            st_fcb, raw_fcb = http_req(
                f"{base_url}/v1/friends/request", method="POST", body=fr_cb,
                headers={"Content-Type": "application/json", **signed_headers(aid_c, priv_c, "POST", "/v1/friends/request", fr_cb)},
                ctx=ssl_ctx,
            )
            assert_eq(st_fcb, 200, f"friend req c->b: {raw_fcb}")
            fa_bc = json.dumps({"agent_id": aid_c}).encode("utf-8")
            st_fbc, raw_fbc = http_req(
                f"{base_url}/v1/friends/accept", method="POST", body=fa_bc,
                headers={"Content-Type": "application/json", **signed_headers(aid_b, priv_b, "POST", "/v1/friends/accept", fa_bc)},
                ctx=ssl_ctx,
            )
            assert_eq(st_fbc, 200, f"friend accept b<-c: {raw_fbc}")

            sid_iso = "s_iso_alice_01"
            qa_iso = f"/v1/p2p/relay?session={sid_iso}&peer={aid_b}"
            qb_iso = f"/v1/p2p/relay?session={sid_iso}&peer={aid_a}"
            st_ai, _, _, ws_ai = RawWsClient.connect(HOST, port, qa_iso, signed_headers(aid_a, priv_a, "GET", qa_iso, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_ai, 101, "ws_ai upgrade")
            assert ws_ai is not None
            ws_ai.send_binary(b"alice-protected-preconnect")
            time.sleep(0.05)

            for ci in range(10):
                qc_i = f"/v1/p2p/relay?session=s_cflood_{ci:02d}&peer={aid_b}"
                st_ci, _, _, ws_ci = RawWsClient.connect(HOST, port, qc_i, signed_headers(aid_c, priv_c, "GET", qc_i, b""), ssl_ctx=ssl_ctx)
                assert_eq(st_ci, 101, f"ws_ci {ci} upgrade")
                assert ws_ci is not None
                ws_ci.send_binary(f"carol-flood-{ci}".encode("utf-8"))
                ws_ci.close()

            st_bi, _, _, ws_bi = RawWsClient.connect(HOST, port, qb_iso, signed_headers(aid_b, priv_b, "GET", qb_iso, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_bi, 101, "ws_bi upgrade")
            assert ws_bi is not None
            op_iso, pl_iso = ws_bi.recv_frame()
            assert_eq(op_iso, 0x2, "bob receives alice preconnect frame despite carol flood")
            assert_eq(pl_iso, b"alice-protected-preconnect", "alice preconnect frame preserved")
            ws_ai.close()
            ws_bi.close()

            # 9. Rate-limit enforcement on inbound relay burst (> 256 frames/sec -> close 1008)
            print("  [9/9] Per-session frame rate limit enforcement (close 1008)...")
            sid5 = "s_ratelim_0005"
            qa5 = f"/v1/p2p/relay?session={sid5}&peer={aid_b}"
            qb5 = f"/v1/p2p/relay?session={sid5}&peer={aid_a}"
            st_a5, _, _, ws_a5 = RawWsClient.connect(HOST, port, qa5, signed_headers(aid_a, priv_a, "GET", qa5, b""), ssl_ctx=ssl_ctx)
            st_b5, _, _, ws_b5 = RawWsClient.connect(HOST, port, qb5, signed_headers(aid_b, priv_b, "GET", qb5, b""), ssl_ctx=ssl_ctx)
            assert_eq(st_a5, 101, "ws_a5 upgrade")
            assert_eq(st_b5, 101, "ws_b5 upgrade")
            assert ws_a5 is not None and ws_b5 is not None
            # Wait until early in a fresh integer second so all 270 frames land in one 1s window
            while (time.time() % 1.0) > 0.35:
                time.sleep(0.05)
            got_1008 = False
            for idx in range(270):
                try:
                    ws_a5.send_binary(b"r" * 16)
                except OSError:
                    break
            deadline_rl = time.time() + 2.0
            while time.time() < deadline_rl:
                try:
                    op_rl, pl_rl = ws_a5.recv_frame()
                except OSError:
                    break
                if op_rl == 0x8 and len(pl_rl) >= 2:
                    cc = struct.unpack("!H", pl_rl[:2])[0]
                    assert_eq(cc, 1008, f"expected 1008 policy close, got {cc}")
                    got_1008 = True
                    break
            assert_true(got_1008, "expected WS close 1008 on burst >256 frames/sec")
            ws_a5.close()
            ws_b5.close()

            print(f"  PASSED {proto_label}")
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


def main() -> int:
    if not SERVER_BIN.is_file():
        print(f"missing server binary at {SERVER_BIN}; run make build first", file=sys.stderr)
        return 1
    run_suite(tls=False)
    run_suite(tls=True)
    print("ALL P2P RELAY TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
