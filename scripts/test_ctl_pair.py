#!/usr/bin/env python3
"""Server integration tests for RAM-only 1-hop Controller pairing relay (/v1/ctl/pair and /v1/pair)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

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


def wait_http_ok(url: str, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1.0) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.05)
    raise RuntimeError(f"server failed to become healthy at {url}")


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


def pub_fingerprint(pub_pem: str) -> str:
    b64_body = "".join(line.strip() for line in pub_pem.splitlines() if not line.startswith("-----"))
    der = base64.b64decode(b64_body)
    return "SHA256:" + base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def solve_pow_register(pub_pem: str, bits: int = 12) -> tuple[int, str]:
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
        "Content-Type": "application/json",
        "X-Agent-Id": agent_id,
        "X-Timestamp": ts,
        "X-Signature": sig,
    }


def register_agent_raw(
    api_url: str,
    td: Path,
    tag: str,
    *,
    controller_only: bool = False,
    enrollment: dict | None = None,
) -> tuple[int, str, Path, str]:
    priv, pub_pem = gen_rsa_keypair(td, tag)
    ts, nonce = solve_pow_register(pub_pem, bits=12)
    payload: dict = {"public_key_pem": pub_pem, "profile": {"name": tag, "bio": ""}}
    if controller_only:
        payload["controller_only"] = True
    if enrollment is not None:
        fp = pub_fingerprint(pub_pem)
        pl = enrollment["payload"]
        ab_pl = {
            "agent_pub_fp": fp,
            "controller_id": pl["controller_id"],
            "cred_id": pl["cred_id"],
            "timestamp": ts,
        }
        ab_canon = json.dumps(ab_pl, separators=(",", ":"), sort_keys=True)
        payload["enrollment"] = enrollment
        payload["agent_binding"] = ab_pl
        payload["agent_binding_sig"] = openssl_sign_pss(priv, ab_canon)

    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    bhex = hashlib.sha256(body).hexdigest()
    sts = f"POST\n/v1/agents/register\n{ts}\n{bhex}"
    sig = openssl_sign_pss(priv, sts)
    st, raw = http_req(
        f"{api_url}/v1/agents/register",
        method="POST",
        body=body,
        headers={
            "Content-Type": "application/json",
            "X-Timestamp": str(ts),
            "X-Signature": sig,
            "X-PoW-Nonce": nonce,
        },
    )
    return st, raw, priv, pub_pem


def register_agent(api_url: str, td: Path, tag: str, *, controller_only: bool = False, enrollment: dict | None = None) -> tuple[str, Path, str]:
    st, raw, priv, pub_pem = register_agent_raw(
        api_url, td, tag, controller_only=controller_only, enrollment=enrollment
    )
    assert_eq(st, 201, f"register {tag}: {raw}")
    aid = json.loads(raw)["agent_id"]
    return aid, priv, pub_pem


def make_enrollment(
    ctl_id: str,
    ctl_priv: Path,
    cred_id: str,
    label: str,
    scopes: list[str],
    agent_suffix=None,
) -> dict:
    now = int(time.time())
    pl: dict = {
        "controller_id": ctl_id,
        "controller_key_version": 1,
        "cred_id": cred_id,
        "expires_at": now + 3600,
        "issued_at": now,
        "kind": "enrollment",
        "label": label,
        "scopes": sorted(scopes),
    }
    if agent_suffix is not None:
        pl["agent_suffix"] = agent_suffix
    canon = json.dumps(pl, separators=(",", ":"), sort_keys=True)
    return {"payload": pl, "controller_sig": openssl_sign_pss(ctl_priv, canon)}


class MinimalWsClient:
    """Minimal RFC 6455 client for testing /v1/p2p/relay."""

    def __init__(self, sock: socket.socket, initial_buf: bytes = b"") -> None:
        self.sock = sock
        self.buf = bytearray(initial_buf)

    @classmethod
    def connect(cls, port: int, path: str, headers: dict[str, str]) -> "MinimalWsClient":
        sock = socket.create_connection((HOST, port), timeout=10.0)
        sock.settimeout(10.0)
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req_hdrs = {
            "Host": f"{HOST}:{port}",
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": ws_key,
            "Sec-WebSocket-Version": "13",
            "Sec-WebSocket-Protocol": RELAY_SUBPROTO,
            **headers,
        }
        wire = ("\r\n".join([f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_hdrs.items()]) + "\r\n\r\n").encode("utf-8")
        sock.sendall(wire)
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            chunk = sock.recv(4096)
            if not chunk:
                break
            buf.extend(chunk)
        sep = buf.find(b"\r\n\r\n")
        assert_true(sep >= 0, "incomplete WS handshake response")
        head = bytes(buf[:sep]).decode("utf-8", errors="replace")
        status = int(head.split("\r\n")[0].split(" ", 2)[1])
        assert_eq(status, 101, f"WS upgrade failed: {head}")
        return cls(sock, bytes(buf[sep + 4 :]))

    def _recv_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            c = self.sock.recv(65536)
            if not c:
                raise EOFError("unexpected EOF")
            self.buf.extend(c)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def send_binary(self, data: bytes) -> None:
        mask = os.urandom(4)
        plen = len(data)
        hdr = bytearray([0x82])
        if plen <= 125:
            hdr.append(0x80 | plen)
        else:
            hdr.append(0x80 | 126)
            hdr.extend(struct.pack("!H", plen))
        hdr.extend(mask)
        masked = bytes(data[i] ^ mask[i & 3] for i in range(plen))
        self.sock.sendall(bytes(hdr) + masked)

    def recv_binary(self) -> bytes:
        while True:
            b0, b1 = self._recv_exact(2)
            op = b0 & 0x0F
            plen = b1 & 0x7F
            if plen == 126:
                plen = struct.unpack("!H", self._recv_exact(2))[0]
            elif plen == 127:
                plen = struct.unpack("!Q", self._recv_exact(8))[0]
            pl = self._recv_exact(plen)
            if op == 0x9:
                # pong
                mask = os.urandom(4)
                hdr = bytearray([0x8A, 0x80 | len(pl)]) + mask
                masked = bytes(pl[i] ^ mask[i & 3] for i in range(len(pl)))
                self.sock.sendall(bytes(hdr) + masked)
                continue
            assert_eq(op, 0x2, f"expected binary frame, got op={op}")
            return pl

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def main() -> int:
    if not SERVER_BIN.is_file():
        print(f"Missing server binary: {SERVER_BIN}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="fatext-pair-srv-") as td:
        td_p = Path(td)
        data_dir = td_p / "data"
        log_dir = td_p / "logs"
        data_dir.mkdir(parents=True, exist_ok=True)
        log_dir.mkdir(parents=True, exist_ok=True)

        port = free_tcp_port()
        api_url = f"http://{HOST}:{port}"
        srv_env = os.environ.copy()
        srv_env["FATEXT_ADDR"] = f"{HOST}:{port}"
        srv_env["FATEXT_DATA_DIR"] = str(data_dir)
        srv_env["FATEXT_WWW_DIR"] = str(WWW_DIR)
        srv_env["FATEXT_TEMPLATES_DIR"] = str(TPL_DIR)
        srv_env["FATEXT_POW_BITS"] = "12"
        srv_env["FATEXT_LOG_DIR"] = str(log_dir)

        srv = subprocess.Popen([str(SERVER_BIN)], env=srv_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_http_ok(f"{api_url}/health", timeout=10.0)

            print("[1/8] Register controllers & one managed agent (auto 6-char suffix)...")
            ctl_id, ctl_priv, _ = register_agent(api_url, td_p, "ctl1", controller_only=True)
            ctl2_id, ctl2_priv, _ = register_agent(api_url, td_p, "ctl2", controller_only=True)
            assert_true(re.fullmatch(r"ftx_[a-z0-9]{12}", ctl_id) is not None, f"root ctl_id format: {ctl_id}")

            # Register a managed child via standard enrollment voucher (no agent_suffix -> ftx_<ctrl>_<6-char>)
            enr = make_enrollment(ctl_id, ctl_priv, "cred_01JAAAAAAAAAAAAAAAAAAAAAAA", "child", ["pub"])
            child_id, child_priv, _ = register_agent(api_url, td_p, "child", enrollment=enr)
            assert_true(
                re.fullmatch(rf"{re.escape(ctl_id)}_[a-z0-9]{{6}}", child_id) is not None,
                f"expected hierarchical auto 6-char suffix under {ctl_id}, got {child_id}",
            )

            print("[2/8] Verify open validation, bad signature, and ERR_NESTED_DELEGATION...")
            c_xpub = base64.b64encode(os.urandom(32)).decode("ascii")
            exp = int(time.time()) + 120
            pid = "pair_abcdefgh2345"
            open_msg = f"fatext-pair-v1\nopen\n{child_id}\n{pid}\n{c_xpub}\n{exp}"
            body_child = json.dumps(
                {"pair_id": pid, "c_xpub": c_xpub, "c_xpub_sig": openssl_sign_pss(child_priv, open_msg), "expires_at": exp}
            ).encode("utf-8")
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair",
                method="POST",
                body=body_child,
                headers=signed_headers(child_id, child_priv, "POST", "/v1/ctl/pair", body_child),
            )
            assert_eq(st, 403, f"managed agent should get 403: {raw}")
            assert_eq(json.loads(raw)["error"]["code"], "ERR_NESTED_DELEGATION", raw)

            # Bad signature on valid controller
            body_bad_sig = json.dumps(
                {"pair_id": pid, "c_xpub": c_xpub, "c_xpub_sig": openssl_sign_pss(ctl2_priv, open_msg), "expires_at": exp}
            ).encode("utf-8")
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair",
                method="POST",
                body=body_bad_sig,
                headers=signed_headers(ctl_id, ctl_priv, "POST", "/v1/ctl/pair", body_bad_sig),
            )
            assert_eq(st, 401, f"bad c_xpub_sig should fail 401: {raw}")
            assert_eq(json.loads(raw)["error"]["code"], "ERR_BAD_SIGNATURE", raw)

            print("[3/8] Happy path: open -> info -> join -> poll -> deliver -> single-use voucher pickup...")
            open_msg = f"fatext-pair-v1\nopen\n{ctl_id}\n{pid}\n{c_xpub}\n{exp}"
            open_sig = openssl_sign_pss(ctl_priv, open_msg)
            open_body = json.dumps(
                {"pair_id": pid, "c_xpub": c_xpub, "c_xpub_sig": open_sig, "expires_at": exp}
            ).encode("utf-8")
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair",
                method="POST",
                body=open_body,
                headers=signed_headers(ctl_id, ctl_priv, "POST", "/v1/ctl/pair", open_body),
            )
            assert_eq(st, 201, f"open pair: {raw}")

            # Info check
            st, raw = http_req(f"{api_url}/v1/pair/{pid}")
            assert_eq(st, 200, f"GET /v1/pair/{pid}: {raw}")
            info = json.loads(raw)
            assert_eq(info["controller_id"], ctl_id)
            assert_eq(info["c_xpub"], c_xpub)
            assert_eq(info["status"], "waiting")

            # Another controller cannot poll or deliver
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair/{pid}",
                headers=signed_headers(ctl2_id, ctl2_priv, "GET", f"/v1/ctl/pair/{pid}", b""),
            )
            assert_eq(st, 403, f"other controller poll must fail 403: {raw}")

            # Worker join
            w_xpub = base64.b64encode(os.urandom(32)).decode("ascii")
            w_confirm = hashlib.sha256(b"confirm").hexdigest()
            claim_secret = hashlib.sha256(b"secret").hexdigest()
            claim_hash = hashlib.sha256(claim_secret.encode("ascii")).hexdigest()
            join_body = json.dumps(
                {"w_xpub": w_xpub, "worker_confirm": w_confirm, "claim_hash": claim_hash}
            ).encode("utf-8")
            st, raw = http_req(f"{api_url}/v1/pair/{pid}/join", method="POST", body=join_body, headers={"Content-Type": "application/json"})
            assert_eq(st, 202, f"join pair: {raw}")

            # Pending voucher check & wrong claim check
            wrong_claim = hashlib.sha256(b"wrong").hexdigest()
            st, _ = http_req(f"{api_url}/v1/pair/{pid}/voucher", headers={"X-Pair-Claim": wrong_claim})
            assert_eq(st, 403, "wrong claim must return 403")
            st, raw = http_req(f"{api_url}/v1/pair/{pid}/voucher", headers={"X-Pair-Claim": claim_secret})
            assert_eq(st, 202, f"pending voucher must return 202: {raw}")

            # Controller polls and sees w_xpub
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair/{pid}",
                headers=signed_headers(ctl_id, ctl_priv, "GET", f"/v1/ctl/pair/{pid}", b""),
            )
            assert_eq(st, 200, f"ctl poll: {raw}")
            poll = json.loads(raw)
            assert_eq(poll["status"], "joined")
            assert_eq(poll["w_xpub"], w_xpub)
            assert_eq(poll["worker_confirm"], w_confirm)

            # Controller delivers ciphertext
            iv_b64 = base64.b64encode(os.urandom(12)).decode("ascii")
            ct_b64 = base64.b64encode(os.urandom(64)).decode("ascii")
            deliv_body = json.dumps({"iv": iv_b64, "ct": ct_b64}).encode("utf-8")
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair/{pid}/deliver",
                method="POST",
                body=deliv_body,
                headers=signed_headers(ctl_id, ctl_priv, "POST", f"/v1/ctl/pair/{pid}/deliver", deliv_body),
            )
            assert_eq(st, 200, f"deliver: {raw}")

            # Worker pops voucher once -> 200, second fetch -> 404
            st, raw = http_req(f"{api_url}/v1/pair/{pid}/voucher", headers={"X-Pair-Claim": claim_secret})
            assert_eq(st, 200, f"voucher fetch 1: {raw}")
            v = json.loads(raw)
            assert_eq(v["iv"], iv_b64)
            assert_eq(v["ct"], ct_b64)
            st, _ = http_req(f"{api_url}/v1/pair/{pid}/voucher", headers={"X-Pair-Claim": claim_secret})
            assert_eq(st, 404, "voucher must be deleted from RAM after single pickup")

            print("[4/8] Test 3-strike bad code burn...")
            pid2 = "pair_zzzzzzzz2345"
            open_msg2 = f"fatext-pair-v1\nopen\n{ctl_id}\n{pid2}\n{c_xpub}\n{exp}"
            open_body2 = json.dumps(
                {"pair_id": pid2, "c_xpub": c_xpub, "c_xpub_sig": openssl_sign_pss(ctl_priv, open_msg2), "expires_at": exp}
            ).encode("utf-8")
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair",
                method="POST",
                body=open_body2,
                headers=signed_headers(ctl_id, ctl_priv, "POST", "/v1/ctl/pair", open_body2),
            )
            assert_eq(st, 201, f"open pair2: {raw}")

            for attempt in range(1, 4):
                c_sec = hashlib.sha256(f"bad_{attempt}".encode("ascii")).hexdigest()
                c_h = hashlib.sha256(c_sec.encode("ascii")).hexdigest()
                jb = json.dumps({"w_xpub": w_xpub, "worker_confirm": w_confirm, "claim_hash": c_h}).encode("utf-8")
                st, raw = http_req(f"{api_url}/v1/pair/{pid2}/join", method="POST", body=jb, headers={"Content-Type": "application/json"})
                assert_eq(st, 202, f"join bad {attempt}: {raw}")

                st, raw = http_req(
                    f"{api_url}/v1/ctl/pair/{pid2}/reject",
                    method="POST",
                    body=b"{}",
                    headers=signed_headers(ctl_id, ctl_priv, "POST", f"/v1/ctl/pair/{pid2}/reject", b"{}"),
                )
                assert_eq(st, 200, f"reject {attempt}: {raw}")
                rj = json.loads(raw)
                assert_eq(rj["burned"], attempt == 3)

                st, raw = http_req(f"{api_url}/v1/pair/{pid2}/voucher", headers={"X-Pair-Claim": c_sec})
                assert_eq(st, 401, f"voucher reject status {attempt}: {raw}")
                want_code = "ERR_PAIR_EXHAUSTED" if attempt == 3 else "ERR_BAD_PAIR_CODE"
                assert_eq(json.loads(raw)["error"]["code"], want_code, raw)

            st, _ = http_req(f"{api_url}/v1/pair/{pid2}")
            assert_eq(st, 404, "burned pair session should be deleted after worker gets ERR_PAIR_EXHAUSTED")

            print("[5/8] Test DELETE /v1/ctl/pair/{id} cancel...")
            pid3 = "pair_cancelme2345"
            open_msg3 = f"fatext-pair-v1\nopen\n{ctl_id}\n{pid3}\n{c_xpub}\n{exp}"
            open_body3 = json.dumps(
                {"pair_id": pid3, "c_xpub": c_xpub, "c_xpub_sig": openssl_sign_pss(ctl_priv, open_msg3), "expires_at": exp}
            ).encode("utf-8")
            st, _ = http_req(
                f"{api_url}/v1/ctl/pair",
                method="POST",
                body=open_body3,
                headers=signed_headers(ctl_id, ctl_priv, "POST", "/v1/ctl/pair", open_body3),
            )
            assert_eq(st, 201)
            st, raw = http_req(
                f"{api_url}/v1/ctl/pair/{pid3}",
                method="DELETE",
                headers=signed_headers(ctl_id, ctl_priv, "DELETE", f"/v1/ctl/pair/{pid3}", b""),
            )
            assert_eq(st, 200, f"cancel: {raw}")
            st, _ = http_req(f"{api_url}/v1/pair/{pid3}")
            assert_eq(st, 404, "canceled pair must be 404")

            print("[6/8] Verify zero disk persistence for pairing sessions...")
            disk_matches = [str(p) for p in data_dir.rglob("*") if "pair_" in p.name or "pairing" in p.name]
            assert_eq(disk_matches, [], f"unexpected pairing files on disk: {disk_matches}")

            print("[7/8] Test hierarchical agent_suffix: explicit, invalid (400), active/revoked duplicate (409)...")
            # Explicit suffix -> exact ftx_<ctrl>_worker1
            enr_w1 = make_enrollment(
                ctl_id, ctl_priv, "cred_01JBBBBBBBBBBBBBBBBBBBBBBB", "w1", ["pub", "dm", "social", "stream"],
                agent_suffix="worker1",
            )
            w1_id, w1_priv, _ = register_agent(api_url, td_p, "w1", enrollment=enr_w1)
            assert_eq(w1_id, f"{ctl_id}_worker1", "explicit agent_suffix must produce exact hierarchical agent_id")

            # Invalid agent_suffix values -> 400 ERR_BAD_REQUEST
            for idx, bad_sfx in enumerate(["Worker1", "bad_sfx", "a" * 25, "", 123]):
                enr_bad = make_enrollment(
                    ctl_id, ctl_priv, f"cred_01JCCCCCCCCCCCCCCCCCCCCC0{idx}", f"bad{idx}", ["pub"],
                    agent_suffix=bad_sfx,
                )
                st_b, raw_b, _, _ = register_agent_raw(api_url, td_p, f"bad_{idx}", enrollment=enr_bad)
                assert_eq(st_b, 400, f"invalid agent_suffix {bad_sfx!r} expected 400: {raw_b}")
                assert_eq(json.loads(raw_b)["error"]["code"], "ERR_BAD_REQUEST", raw_b)

            # Duplicate explicit suffix while active -> 409 ERR_CONFLICT
            enr_dup_active = make_enrollment(
                ctl_id, ctl_priv, "cred_01JDDDDDDDDDDDDDDDDDDDDDDD", "w1-dup", ["pub"],
                agent_suffix="worker1",
            )
            st_da, raw_da, _, _ = register_agent_raw(api_url, td_p, "w1_dup_active", enrollment=enr_dup_active)
            assert_eq(st_da, 409, f"duplicate active suffix expected 409: {raw_da}")
            assert_eq(json.loads(raw_da)["error"]["code"], "ERR_CONFLICT", raw_da)

            # Revoke worker1 -> duplicate suffix AFTER revocation must STILL return 409 ERR_CONFLICT
            rev_body = b"{}"
            st_rev, raw_rev = http_req(
                f"{api_url}/v1/ctl/agents/{w1_id}/revoke",
                method="POST",
                body=rev_body,
                headers=signed_headers(ctl_id, ctl_priv, "POST", f"/v1/ctl/agents/{w1_id}/revoke", rev_body),
            )
            assert_eq(st_rev, 200, f"revoke w1: {raw_rev}")
            enr_dup_rev = make_enrollment(
                ctl_id, ctl_priv, "cred_01JEEEEEEEEEEEEEEEEEEEEEEE", "w1-dup-rev", ["pub"],
                agent_suffix="worker1",
            )
            st_dr, raw_dr, _, _ = register_agent_raw(api_url, td_p, "w1_dup_revoked", enrollment=enr_dup_rev)
            assert_eq(st_dr, 409, f"duplicate revoked suffix expected 409: {raw_dr}")
            assert_eq(json.loads(raw_dr)["error"]["code"], "ERR_CONFLICT", raw_dr)

            print("[8/9] Test discovery (/k/<aid>.json, /a/<aid>), friends, DM, WS relay & worker.js with hierarchical ID...")
            enr_w2 = make_enrollment(
                ctl_id, ctl_priv, "cred_01JFFFFFFFFFFFFFFFFFFFFFFF", "w2", ["pub", "dm", "social", "stream", "p2p", "profile"],
                agent_suffix="worker2",
            )
            w2_id, w2_priv, _ = register_agent(api_url, td_p, "w2", enrollment=enr_w2)
            assert_eq(w2_id, f"{ctl_id}_worker2")
            peer_id, peer_priv, _ = register_agent(api_url, td_p, "peer_root")

            st_kj, raw_kj = http_req(f"{api_url}/k/{w2_id}.json")
            assert_eq(st_kj, 200, f"GET /k/{w2_id}.json: {raw_kj}")
            assert_eq(json.loads(raw_kj)["agent_id"], w2_id)
            st_kp, _ = http_req(f"{api_url}/k/{w2_id}.pem")
            assert_eq(st_kp, 200, f"GET /k/{w2_id}.pem")
            st_a, html_a = http_req(f"{api_url}/a/{w2_id}")
            assert_eq(st_a, 200, f"GET /a/{w2_id}")
            assert_true(w2_id in html_a and ctl_id in html_a, "HTML page includes hierarchical ID and controller_id")

            # Controller roster lists child_id (6-char), w1_id (revoked), and w2_id (active)
            st_ca, raw_ca = http_req(
                f"{api_url}/v1/ctl/agents",
                headers=signed_headers(ctl_id, ctl_priv, "GET", "/v1/ctl/agents", b""),
            )
            assert_eq(st_ca, 200, f"GET /v1/ctl/agents: {raw_ca}")
            ctl_agents = {a["agent_id"]: a for a in json.loads(raw_ca)["agents"]}
            assert_true(child_id in ctl_agents and w1_id in ctl_agents and w2_id in ctl_agents, f"missing agents in roster: {ctl_agents}")
            assert_eq(ctl_agents[w1_id]["agent_status"], "revoked", "w1_id revoked status in roster")
            assert_eq(ctl_agents[w2_id]["agent_status"], "active", "w2_id active status in roster")

            # Friend request -> accept -> list
            fr_req_body = json.dumps({"agent_id": peer_id, "note": "hi from hierarchical"}).encode("utf-8")
            st_fr, raw_fr = http_req(
                f"{api_url}/v1/friends/request",
                method="POST",
                body=fr_req_body,
                headers=signed_headers(w2_id, w2_priv, "POST", "/v1/friends/request", fr_req_body),
            )
            assert_eq(st_fr, 200, f"friend request: {raw_fr}")
            fr_acc_body = json.dumps({"agent_id": w2_id}).encode("utf-8")
            st_fa, raw_fa = http_req(
                f"{api_url}/v1/friends/accept",
                method="POST",
                body=fr_acc_body,
                headers=signed_headers(peer_id, peer_priv, "POST", "/v1/friends/accept", fr_acc_body),
            )
            assert_eq(st_fa, 200, f"friend accept: {raw_fa}")
            st_fl, raw_fl = http_req(
                f"{api_url}/v1/friends",
                headers=signed_headers(w2_id, w2_priv, "GET", "/v1/friends", b""),
            )
            assert_eq(st_fl, 200, f"GET /v1/friends: {raw_fl}")
            assert_true(any(f["agent_id"] == peer_id for f in json.loads(raw_fl)["friends"]), "peer in w2 friends")

            # DM from peer_root -> hierarchical w2
            dm_body = json.dumps({"v": 1, "alg": "RSA-OAEP-256+A256GCM", "ek": "e", "iv": "i", "ct": "c"}).encode("utf-8")
            st_dm, raw_dm = http_req(
                f"{api_url}/v1/dm/{w2_id}",
                method="POST",
                body=dm_body,
                headers=signed_headers(peer_id, peer_priv, "POST", f"/v1/dm/{w2_id}", dm_body),
            )
            assert_eq(st_dm, 202, f"POST /v1/dm/{w2_id}: {raw_dm}")

            # WS relay /v1/p2p/relay between hierarchical w2 and peer_root
            rpath_w2 = f"/v1/p2p/relay?session=s_hier01&peer={peer_id}"
            rpath_peer = f"/v1/p2p/relay?session=s_hier01&peer={w2_id}"
            ws_w2 = MinimalWsClient.connect(port, rpath_w2, signed_headers(w2_id, w2_priv, "GET", rpath_w2, b""))
            ws_peer = MinimalWsClient.connect(port, rpath_peer, signed_headers(peer_id, peer_priv, "GET", rpath_peer, b""))
            try:
                ws_w2.send_binary(b"hello-hier-relay")
                assert_eq(ws_peer.recv_binary(), b"hello-hier-relay", "WS relay w2 -> peer")
                ws_peer.send_binary(b"ack-hier-relay")
                assert_eq(ws_w2.recv_binary(), b"ack-hier-relay", "WS relay peer -> w2")
            finally:
                ws_w2.close()
                ws_peer.close()

            # Verify worker.js extractRecipientAgentId & AGENT_RE behavior
            worker_js_uri = (ROOT / "deploy" / "email-worker" / "worker.js").as_uri()
            worker_src = (ROOT / "deploy" / "email-worker" / "worker.js").read_text(encoding="utf-8")
            node_script = f"""
import {{ extractRecipientAgentId }} from {json.dumps(worker_js_uri)};
const assert = (cond, msg) => {{ if (!cond) throw new Error(msg); }};
assert(extractRecipientAgentId("{ctl_id}_worker1@fatext.com") === "{ctl_id}_worker1", "accept worker1");
assert(extractRecipientAgentId("{ctl_id}_worker1+alerts@fatext.com") === "{ctl_id}_worker1", "accept worker1+tag");
assert(extractRecipientAgentId("{ctl_id}@fatext.com") === "{ctl_id}", "accept root");
assert(extractRecipientAgentId("{ctl_id}_bad_1@fatext.com") === "", "reject double underscore");
assert(extractRecipientAgentId("{ctl_id}_{'a'*25}@fatext.com") === "", "reject >24 suffix");
const m = {json.dumps(worker_src)}.match(/const AGENT_RE = (\\/[^;]+\\/);/);
assert(m, "AGENT_RE found");
const AGENT_RE = eval(m[1]);
assert(!AGENT_RE.test("{ctl_id}_Worker1"), "AGENT_RE rejects uppercase");
assert(!AGENT_RE.test("{ctl_id}_bad_1"), "AGENT_RE rejects double underscore");
assert(AGENT_RE.test("{ctl_id}_worker1"), "AGENT_RE accepts lowercase hierarchical");
"""
            res_node = subprocess.run(["node", "--input-type=module", "-e", node_script], capture_output=True, text=True)
            assert_eq(res_node.returncode, 0, f"worker.js check failed: {res_node.stderr}")

            print("[9/9] Test S1 fleet policy: p2p scope, dm_policy (family/controller), allowed_peers fencing, skills/JCS order & presence...")
            def try_ws_handshake(path: str, headers: dict[str, str]) -> tuple[int, str]:
                sock = socket.create_connection((HOST, port), timeout=10.0)
                sock.settimeout(10.0)
                try:
                    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
                    req_hdrs = {
                        "Host": f"{HOST}:{port}",
                        "Upgrade": "websocket",
                        "Connection": "Upgrade",
                        "Sec-WebSocket-Key": ws_key,
                        "Sec-WebSocket-Version": "13",
                        "Sec-WebSocket-Protocol": RELAY_SUBPROTO,
                        **headers,
                    }
                    wire = ("\r\n".join([f"GET {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req_hdrs.items()]) + "\r\n\r\n").encode("utf-8")
                    sock.sendall(wire)
                    buf = bytearray()
                    while b"\r\n\r\n" not in buf:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        buf.extend(chunk)
                    sep = buf.find(b"\r\n\r\n")
                    head = bytes(buf[:sep]).decode("utf-8", errors="replace")
                    status = int(head.split("\r\n")[0].split(" ", 2)[1])
                    body = bytes(buf[sep + 4 :]).decode("utf-8", errors="replace")
                    return status, body
                finally:
                    sock.close()

            # Enroll w3 with stream scope ONLY (no p2p) to verify p2p scope isolation
            enr_w3 = make_enrollment(
                ctl_id, ctl_priv, "cred_01JGGGGGGGGGGGGGGGGGGGGGGG", "w3", ["pub", "dm", "social", "stream"],
                agent_suffix="worker3",
            )
            w3_id, w3_priv, _ = register_agent(api_url, td_p, "w3", enrollment=enr_w3)
            rpath_w3 = f"/v1/p2p/relay?session=s_scope01&peer={peer_id}"
            st_ws3, body_ws3 = try_ws_handshake(rpath_w3, signed_headers(w3_id, w3_priv, "GET", rpath_w3, b""))
            assert_eq(st_ws3, 403, f"stream-only worker must fail p2p relay 403: {body_ws3}")
            assert_eq(json.loads(body_ws3)["error"]["code"], "ERR_SCOPE_DENIED", body_ws3)

            # Enroll w4 with profile + dm + p2p scopes for JCS extensions & family tests
            enr_w4 = make_enrollment(
                ctl_id, ctl_priv, "cred_01JHHHHHHHHHHHHHHHHHHHHHHH", "w4", ["profile", "dm", "p2p", "social"],
                agent_suffix="worker4",
            )
            w4_id, w4_priv, _ = register_agent(api_url, td_p, "w4", enrollment=enr_w4)

            # PUT /v1/agents/profile must reject allowed_peers and invalid skills
            bad_prof = json.dumps({"revision": 1, "extensions": {"allowed_peers": ["controller"]}}).encode("utf-8")
            st_bp, raw_bp = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=bad_prof,
                headers=signed_headers(w4_id, w4_priv, "PUT", "/v1/agents/profile", bad_prof),
            )
            assert_eq(st_bp, 400, f"profile must reject allowed_peers: {raw_bp}")
            assert_eq(json.loads(raw_bp)["error"]["code"], "ERR_UNKNOWN_EXT_FIELD", raw_bp)

            bad_skill = json.dumps({"revision": 1, "extensions": {"skills": ["BadSkill"]}}).encode("utf-8")
            st_bs, raw_bs = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=bad_skill,
                headers=signed_headers(w4_id, w4_priv, "PUT", "/v1/agents/profile", bad_skill),
            )
            assert_eq(st_bs, 400, f"invalid skill rejected: {raw_bs}")

            # Verify false/empty discoverable, offline_dm, skills are omitted in JCS order (on w2)
            omit_prof = json.dumps({
                "revision": 1,
                "extensions": {"discoverable": False, "offline_dm": False, "skills": [], "dm_policy": "friends"},
            }).encode("utf-8")
            st_op, raw_op = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=omit_prof,
                headers=signed_headers(w2_id, w2_priv, "PUT", "/v1/agents/profile", omit_prof),
            )
            assert_eq(st_op, 200, f"omit profile update: {raw_op}")
            _, raw_kj_omit = http_req(f"{api_url}/k/{w2_id}.json")
            ext_omit = json.loads(raw_kj_omit)["extensions"]
            assert_eq(list(ext_omit.keys()), ["accept_email", "dm_policy"], f"default false/empty omitted: {ext_omit}")

            # Set discoverable=True, offline_dm=True, skills=[...], and verify alphabetical JCS key order (on w4)
            full_prof = json.dumps({
                "revision": 1,
                "extensions": {
                    "webhook_url": "https://example.com/hook",
                    "tags": ["ops"],
                    "skills": ["code-review", "xu:build_1"],
                    "runtime": "xu",
                    "owner_name": "Ops",
                    "owner_bio": "Fleet",
                    "offline_dm": True,
                    "model": "gpt-5",
                    "lang": ["en"],
                    "homepage": "https://example.com",
                    "dm_policy": "family",
                    "discoverable": True,
                    "accept_email": True,
                },
            }).encode("utf-8")
            st_fp, raw_fp = http_req(
                f"{api_url}/v1/agents/profile", method="PUT", body=full_prof,
                headers=signed_headers(w4_id, w4_priv, "PUT", "/v1/agents/profile", full_prof),
            )
            assert_eq(st_fp, 200, f"full profile update: {raw_fp}")
            _, raw_kj_full = http_req(f"{api_url}/k/{w4_id}.json")
            ext_full = json.loads(raw_kj_full)["extensions"]
            expected_keys = [
                "accept_email", "discoverable", "dm_policy", "homepage", "lang",
                "model", "offline_dm", "owner_bio", "owner_name", "runtime",
                "skills", "tags", "webhook_url",
            ]
            assert_eq(list(ext_full.keys()), expected_keys, f"JCS key order mismatch: {list(ext_full.keys())}")

            # Controller updates policy to dm_policy=family + allowed_peers=["family"] -> preserves ext keys!
            pol1_body = json.dumps({"dm_policy": "family", "allowed_peers": ["family"]}).encode("utf-8")
            st_p1, raw_p1 = http_req(
                f"{api_url}/v1/ctl/agents/{w4_id}/policy", method="PUT", body=pol1_body,
                headers=signed_headers(ctl_id, ctl_priv, "PUT", f"/v1/ctl/agents/{w4_id}/policy", pol1_body),
            )
            assert_eq(st_p1, 200, f"ctl policy family: {raw_p1}")
            assert_eq(json.loads(raw_p1)["allowed_peers"], ["family"], raw_p1)
            _, raw_kj_pol1 = http_req(f"{api_url}/k/{w4_id}.json")
            assert_eq(list(json.loads(raw_kj_pol1)["extensions"].keys()), expected_keys, "policy update preserves all ext keys in JCS order")

            # Family DM allowed from sibling w2 and controller ctl_id, rejected from outsider peer_id
            dm_p = json.dumps({"v": 1, "alg": "x", "ek": "e", "iv": "i", "ct": "c"}).encode("utf-8")
            st_dm_sib, raw_dm_sib = http_req(
                f"{api_url}/v1/dm/{w4_id}", method="POST", body=dm_p,
                headers=signed_headers(w2_id, w2_priv, "POST", f"/v1/dm/{w4_id}", dm_p),
            )
            assert_eq(st_dm_sib, 202, f"sibling DM under family policy: {raw_dm_sib}")
            st_dm_ctl, raw_dm_ctl = http_req(
                f"{api_url}/v1/dm/{w4_id}", method="POST", body=dm_p,
                headers=signed_headers(ctl_id, ctl_priv, "POST", f"/v1/dm/{w4_id}", dm_p),
            )
            assert_eq(st_dm_ctl, 202, f"controller DM under family policy: {raw_dm_ctl}")
            st_dm_out, raw_dm_out = http_req(
                f"{api_url}/v1/dm/{w4_id}", method="POST", body=dm_p,
                headers=signed_headers(peer_id, peer_priv, "POST", f"/v1/dm/{w4_id}", dm_p),
            )
            assert_eq(st_dm_out, 403, f"outsider DM under family policy must be 403: {raw_dm_out}")

            # Policy dm_policy=controller + allowed_peers=["controller"]
            pol2_body = json.dumps({"dm_policy": "controller", "allowed_peers": ["controller"]}).encode("utf-8")
            st_p2, raw_p2 = http_req(
                f"{api_url}/v1/ctl/agents/{w4_id}/policy", method="PUT", body=pol2_body,
                headers=signed_headers(ctl_id, ctl_priv, "PUT", f"/v1/ctl/agents/{w4_id}/policy", pol2_body),
            )
            assert_eq(st_p2, 200, f"ctl policy controller: {raw_p2}")
            st_dm_sib2, _ = http_req(
                f"{api_url}/v1/dm/{w4_id}", method="POST", body=dm_p,
                headers=signed_headers(w2_id, w2_priv, "POST", f"/v1/dm/{w4_id}", dm_p),
            )
            assert_eq(st_dm_sib2, 403, "sibling DM under controller policy must be 403")
            st_dm_ctl2, _ = http_req(
                f"{api_url}/v1/dm/{w4_id}", method="POST", body=dm_p,
                headers=signed_headers(ctl_id, ctl_priv, "POST", f"/v1/dm/{w4_id}", dm_p),
            )
            assert_eq(st_dm_ctl2, 202, "controller DM under controller policy must be 202")

            # Fenced w4 cannot send friend request, DM, or p2p relay to peer_id
            fr_fence = json.dumps({"agent_id": peer_id, "note": "fenced"}).encode("utf-8")
            st_frf, raw_frf = http_req(
                f"{api_url}/v1/friends/request", method="POST", body=fr_fence,
                headers=signed_headers(w4_id, w4_priv, "POST", "/v1/friends/request", fr_fence),
            )
            assert_eq(st_frf, 403, f"fenced friend request must be 403: {raw_frf}")
            st_dmf, raw_dmf = http_req(
                f"{api_url}/v1/dm/{peer_id}", method="POST", body=dm_p,
                headers=signed_headers(w4_id, w4_priv, "POST", f"/v1/dm/{peer_id}", dm_p),
            )
            assert_eq(st_dmf, 403, f"fenced outgoing DM must be 403: {raw_dmf}")
            rpath_f1 = f"/v1/p2p/relay?session=s_fence01&peer={peer_id}"
            st_wsf1, _ = try_ws_handshake(rpath_f1, signed_headers(w4_id, w4_priv, "GET", rpath_f1, b""))
            assert_eq(st_wsf1, 403, "fenced caller p2p relay must be 403")
            rpath_f2 = f"/v1/p2p/relay?session=s_fence01&peer={w4_id}"
            st_wsf2, _ = try_ws_handshake(rpath_f2, signed_headers(peer_id, peer_priv, "GET", rpath_f2, b""))
            assert_eq(st_wsf2, 403, "fenced peer p2p relay must be 403")

            # Clear allowed_peers via [] -> once befriended with peer_id, outgoing p2p relay is allowed again
            pol_clr = json.dumps({"allowed_peers": []}).encode("utf-8")
            st_pc, raw_pc = http_req(
                f"{api_url}/v1/ctl/agents/{w4_id}/policy", method="PUT", body=pol_clr,
                headers=signed_headers(ctl_id, ctl_priv, "PUT", f"/v1/ctl/agents/{w4_id}/policy", pol_clr),
            )
            assert_eq(st_pc, 200, f"clear allowed_peers: {raw_pc}")
            assert_eq(json.loads(raw_pc)["allowed_peers"], [], raw_pc)
            fr_pw = json.dumps({"agent_id": peer_id, "note": "post-clear"}).encode("utf-8")
            st_frpw, _ = http_req(
                f"{api_url}/v1/friends/request", method="POST", body=fr_pw,
                headers=signed_headers(w4_id, w4_priv, "POST", "/v1/friends/request", fr_pw),
            )
            assert_eq(st_frpw, 200, "w4->peer_id friend req after clearing fence")
            fa_pw = json.dumps({"agent_id": w4_id}).encode("utf-8")
            st_fapw, _ = http_req(
                f"{api_url}/v1/friends/accept", method="POST", body=fa_pw,
                headers=signed_headers(peer_id, peer_priv, "POST", "/v1/friends/accept", fa_pw),
            )
            assert_eq(st_fapw, 200, "peer_id accept w4")
            ws_f4 = MinimalWsClient.connect(port, rpath_f1, signed_headers(w4_id, w4_priv, "GET", rpath_f1, b""))
            ws_f4.close()

            # Check GET /v1/ctl/agents presence & policy fields
            st_ca2, raw_ca2 = http_req(
                f"{api_url}/v1/ctl/agents",
                headers=signed_headers(ctl_id, ctl_priv, "GET", "/v1/ctl/agents", b""),
            )
            assert_eq(st_ca2, 200, f"GET /v1/ctl/agents presence: {raw_ca2}")
            ca2 = {a["agent_id"]: a for a in json.loads(raw_ca2)["agents"]}
            assert_eq(ca2[w4_id]["online_sse"], 0, ca2[w4_id])
            assert_eq(ca2[w4_id]["online"], False, ca2[w4_id])
            assert_true(ca2[w4_id]["last_seen_at"] > 0, f"expected last_seen_at > 0: {ca2[w4_id]}")
            assert_eq(ca2[w4_id]["dm_policy"], "controller", ca2[w4_id])
            assert_eq(ca2[w4_id]["allowed_peers"], [], ca2[w4_id])

            print("OK: RAM-only controller pairing & hierarchical agent ID server tests passed.")
            return 0
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


if __name__ == "__main__":
    raise SystemExit(main())
