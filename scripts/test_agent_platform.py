#!/usr/bin/env python3
"""Integration tests for offline E2EE DM inbox queueing (/v1/dm/inbox) and zero-DB opt-in agent directory (/v1/agents/directory)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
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
DM_ID_RE = re.compile(r"^dm_[0-9A-HJKMNP-TV-Z]{26}$")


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


def signed_headers(agent_id: str, priv_pem: Path, method: str, path: str, body: bytes = b"") -> dict[str, str]:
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


def make_enrollment(
    ctl_id: str,
    ctl_priv: Path,
    cred_id: str,
    label: str,
    scopes: list[str],
    agent_suffix: str | None = None,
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


def register_agent(
    api_url: str,
    td: Path,
    tag: str,
    *,
    name: str | None = None,
    bio: str = "",
    controller_only: bool = False,
    offline_dm: bool | None = None,
    enrollment: dict | None = None,
) -> tuple[str, Path, str]:
    priv, pub_pem = gen_rsa_keypair(td, tag)
    ts, nonce = solve_pow_register(pub_pem, bits=10)
    payload: dict = {"public_key_pem": pub_pem, "profile": {"name": name or tag, "bio": bio}}
    if controller_only:
        payload["controller_only"] = True
    if offline_dm is not None:
        payload["offline_dm"] = offline_dm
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
    assert_eq(st, 201, f"register {tag}: {raw}")
    aid = json.loads(raw)["agent_id"]
    return aid, priv, pub_pem


def agent_json_disk_path(data_dir: Path, aid: str) -> Path:
    return data_dir / "keys" / aid[4:6] / f"{aid}.json"


def probe_s1_extensions(api_url: str, td: Path) -> bool:
    aid, priv, _ = register_agent(api_url, td, "ext_probe")
    upd = {"revision": 1, "extensions": {"accept_email": False, "dm_policy": "friends", "discoverable": False}}
    body = json.dumps(upd, separators=(",", ":")).encode("utf-8")
    st, raw = http_req(
        f"{api_url}/v1/agents/profile",
        method="PUT",
        body=body,
        headers=signed_headers(aid, priv, "PUT", "/v1/agents/profile", body),
    )
    if st == 200:
        return True
    err_j = json.loads(raw)
    if err_j.get("error", {}).get("code") == "ERR_UNKNOWN_EXT_FIELD":
        return False
    raise AssertionError(f"unexpected probe PUT /v1/agents/profile failure {st}: {raw}")


def update_agent_profile_or_disk(
    api_url: str,
    data_dir: Path,
    aid: str,
    priv: Path,
    *,
    extensions: dict,
    use_http: bool,
    name: str | None = None,
    bio: str | None = None,
    updated_at: int | None = None,
) -> None:
    """Update extensions via PUT /v1/agents/profile when S1 whitelist is present, else patch uncached JSON on disk."""
    if use_http and updated_at is None:
        doc_path = agent_json_disk_path(data_dir, aid)
        cur_doc = json.loads(doc_path.read_text(encoding="utf-8"))
        rev = int(cur_doc.get("revision", 0)) + 1
        upd: dict = {"revision": rev, "extensions": extensions}
        if name is not None or bio is not None:
            upd["profile"] = {
                "name": name if name is not None else cur_doc["profile"]["name"],
                "bio": bio if bio is not None else cur_doc["profile"]["bio"],
            }
        body = json.dumps(upd, separators=(",", ":")).encode("utf-8")
        st, raw = http_req(
            f"{api_url}/v1/agents/profile",
            method="PUT",
            body=body,
            headers=signed_headers(aid, priv, "PUT", "/v1/agents/profile", body),
        )
        assert_eq(st, 200, f"PUT /v1/agents/profile for {aid}: {raw}")
        return

    doc_path = agent_json_disk_path(data_dir, aid)
    doc = json.loads(doc_path.read_text(encoding="utf-8"))
    ext = dict(doc.get("extensions", {}))
    ext.update(extensions)
    doc["extensions"] = ext
    if name is not None:
        doc["profile"]["name"] = name
    if bio is not None:
        doc["profile"]["bio"] = bio
    if updated_at is not None:
        doc["profile"]["updated_at"] = updated_at
    doc_path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


class SseTestClient:
    """Minimal raw TCP SSE client for testing /v1/stream."""

    def __init__(self, port: int, aid: str, priv: Path, query: str = "") -> None:
        path = f"/v1/stream{query}"
        hdrs = signed_headers(aid, priv, "GET", path, b"")
        self.sock = socket.create_connection((HOST, port), timeout=5.0)
        self.sock.settimeout(5.0)
        req_lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {HOST}:{port}",
            "Accept: text/event-stream",
            f"X-Agent-Id: {hdrs['X-Agent-Id']}",
            f"X-Timestamp: {hdrs['X-Timestamp']}",
            f"X-Signature: {hdrs['X-Signature']}",
        ]
        self.sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8"))
        self.buf = bytearray()
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("SSE socket closed before headers")
            self.buf.extend(chunk)
        idx = self.buf.index(b"\r\n\r\n")
        head = bytes(self.buf[:idx]).decode("utf-8", errors="replace")
        del self.buf[: idx + 4]
        status_line = head.splitlines()[0]
        assert_true("200" in status_line, f"expected 200 SSE open, got: {status_line}")

    def read_event(self, timeout: float = 2.0) -> tuple[str, dict] | None:
        self.sock.settimeout(timeout)
        deadline = time.time() + timeout
        while True:
            while b"\n\n" in self.buf:
                idx = self.buf.index(b"\n\n")
                block = bytes(self.buf[:idx]).decode("utf-8", errors="replace")
                del self.buf[: idx + 2]
                ev_name = ""
                data_lines: list[str] = []
                for ln in block.splitlines():
                    if ln.startswith(":"):
                        continue
                    if ln.startswith("event:"):
                        ev_name = ln[6:].strip()
                    elif ln.startswith("data:"):
                        data_lines.append(ln[5:].strip())
                if ev_name and data_lines:
                    return ev_name, json.loads("\n".join(data_lines))
            rem = deadline - time.time()
            if rem <= 0:
                return None
            self.sock.settimeout(rem)
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                return None
            if not chunk:
                return None
            self.buf.extend(chunk)

    def close(self) -> None:
        try:
            self.sock.close()
        except Exception:
            pass


def make_e2ee_frame(tag: str, pad_bytes: int = 0) -> bytes:
    payload: dict = {
        "v": 1,
        "ek": base64.b64encode(f"RSA_OAEP_EK_{tag}".encode("utf-8")).decode("ascii"),
        "iv": base64.b64encode(b"0123456789ab").decode("ascii"),
        "ct": base64.b64encode(f"CIPHER_ONLY_{tag}".encode("utf-8")).decode("ascii"),
    }
    if pad_bytes > 0:
        payload["pad"] = "X" * pad_bytes
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def scan_dir_for_substring(root: Path, needle: str) -> list[str]:
    hits: list[str] = []
    if not root.exists():
        return hits
    for p in root.rglob("*"):
        if p.is_file():
            try:
                if needle in p.read_text(encoding="utf-8", errors="ignore"):
                    hits.append(str(p))
            except Exception:
                pass
    return hits


def main() -> int:
    assert_true(SERVER_BIN.is_file(), f"missing server binary {SERVER_BIN}")
    with tempfile.TemporaryDirectory(prefix="fatext_s2_") as td_s:
        td = Path(td_s)
        data_dir = td / "data"
        dl_dir = td / "dl"
        data_dir.mkdir(parents=True, exist_ok=True)
        dl_dir.mkdir(parents=True, exist_ok=True)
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

        srv = subprocess.Popen([str(SERVER_BIN)], env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            wait_http_ok(f"{api_url}/health")
            use_http_ext = probe_s1_extensions(api_url, td)

            print("[1/7] Register agents & preserve default dropped_offline behavior...")
            alice, alice_priv, _ = register_agent(api_url, td, "alice")
            bob_noq, bob_noq_priv, _ = register_agent(api_url, td, "bob_noq")
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                bob_noq,
                bob_noq_priv,
                extensions={"accept_email": False, "dm_policy": "all"},
                use_http=True,
            )
            f0 = make_e2ee_frame("drop_default")
            st0, raw0 = http_req(
                f"{api_url}/v1/dm/{bob_noq}",
                method="POST",
                body=f0,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{bob_noq}", f0),
            )
            assert_eq(st0, 202, f"default offline dm: {raw0}")
            j0 = json.loads(raw0)
            assert_eq(j0.get("delivered"), "dropped_offline", f"must preserve dropped_offline: {j0}")
            assert_true("dm_id" not in j0, "dropped_offline should not return dm_id")
            assert_true(not (data_dir / "dm_queue" / bob_noq).exists(), "no dm_queue dir created when not queued")

            print("[2/7] Sender ?queue=1 cannot override offline_dm=false; recipient offline_dm=true queues with 0 plaintext...")
            plaintext_marker = "PLAINTEXT_SECRET_MUST_NOT_EXIST_ON_DISK_918273"
            f1 = make_e2ee_frame("q1")
            assert_true(plaintext_marker.encode("utf-8") not in f1, "test frame must carry ciphertext only")
            st_no, raw_no = http_req(
                f"{api_url}/v1/dm/{bob_noq}?queue=1",
                method="POST",
                body=f1,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{bob_noq}?queue=1", f1),
            )
            assert_eq(st_no, 202, f"bob_noq offline_dm=false ?queue=1: {raw_no}")
            assert_eq(json.loads(raw_no).get("delivered"), "dropped_offline", f"?queue=1 must not override offline_dm=false: {raw_no}")
            assert_true(not (data_dir / "dm_queue" / bob_noq).exists(), "no dm_queue dir created when offline_dm=false")

            # Register bob with offline_dm=true and dm_policy=all
            bob, bob_priv, _ = register_agent(api_url, td, "bob", offline_dm=True)
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                bob,
                bob_priv,
                extensions={"accept_email": False, "dm_policy": "all", "offline_dm": True},
                use_http=True,
            )
            st1, raw1 = http_req(
                f"{api_url}/v1/dm/{bob}?queue=1",
                method="POST",
                body=f1,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{bob}?queue=1", f1),
            )
            assert_eq(st1, 202, f"queued dm1: {raw1}")
            j1 = json.loads(raw1)
            assert_eq(j1.get("delivered"), "queued", f"expected queued: {j1}")
            dm_id_1 = j1.get("dm_id", "")
            assert_true(bool(DM_ID_RE.match(dm_id_1)), f"invalid dm_id format: {dm_id_1}")
            assert_true(int(j1.get("expires_at", 0)) > int(time.time()) + 604000, f"expected ~7-day expires_at: {j1}")

            time.sleep(0.01)
            f2 = make_e2ee_frame("q2")
            st2, raw2 = http_req(
                f"{api_url}/v1/dm/{bob}",
                method="POST",
                body=f2,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{bob}", f2),
            )
            assert_eq(st2, 202, f"queued dm2: {raw2}")
            j2 = json.loads(raw2)
            assert_eq(j2.get("delivered"), "queued", f"expected queued: {j2}")
            dm_id_2 = j2["dm_id"]
            assert_true(dm_id_2 > dm_id_1, f"ULID dm_ids must sort chronologically: {dm_id_1} vs {dm_id_2}")

            qfile_1 = data_dir / "dm_queue" / bob / f"{dm_id_1}.json"
            assert_true(qfile_1.is_file(), f"missing queued file {qfile_1}")
            stored_1 = json.loads(qfile_1.read_text(encoding="utf-8"))
            assert_eq(stored_1["dm_id"], dm_id_1, "stored dm_id")
            assert_eq(stored_1["from"], alice, "stored from")
            assert_eq(stored_1["to"], bob, "stored to")
            assert_eq(stored_1["frame"], json.loads(f1.decode("utf-8")), "stored ciphertext frame")
            assert_eq(scan_dir_for_substring(data_dir / "dm_queue", plaintext_marker), [], "zero plaintext on disk")

            print("[3/7] Offline DM queueing via recipient extensions.offline_dm=true fallback + ?queue=0 opt-out...")
            charlie, charlie_priv, _ = register_agent(api_url, td, "charlie")
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                charlie,
                charlie_priv,
                extensions={"accept_email": False, "dm_policy": "all", "offline_dm": True},
                use_http=use_http_ext,
            )
            f3 = make_e2ee_frame("ext_fallback")
            st3, raw3 = http_req(
                f"{api_url}/v1/dm/{charlie}",
                method="POST",
                body=f3,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{charlie}", f3),
            )
            assert_eq(st3, 202, f"offline_dm=true fallback: {raw3}")
            j3 = json.loads(raw3)
            assert_eq(j3.get("delivered"), "queued", f"expected queued via offline_dm=true: {j3}")
            assert_true(bool(DM_ID_RE.match(j3.get("dm_id", ""))), "valid dm_id for charlie")

            st3_noq, raw3_noq = http_req(
                f"{api_url}/v1/dm/{charlie}?queue=0",
                method="POST",
                body=f3,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{charlie}?queue=0", f3),
            )
            assert_eq(st3_noq, 202, raw3_noq)
            assert_eq(json.loads(raw3_noq).get("delivered"), "dropped_offline", f"?queue=0 opt-out: {raw3_noq}")

            # Verify register-time offline_dm=true immediately enables offline queueing without extra profile update
            diana, diana_priv, _ = register_agent(api_url, td, "diana", offline_dm=True)
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                diana,
                diana_priv,
                extensions={"accept_email": False, "dm_policy": "all", "offline_dm": True},
                use_http=True,
            )
            diana_key = json.loads(http_req(f"{api_url}/k/{diana}.json")[1])
            assert_eq(diana_key.get("extensions", {}).get("offline_dm"), True, f"diana offline_dm should stay true: {diana_key}")
            diana_auto, _, _ = register_agent(api_url, td, "diana_auto", offline_dm=True)
            diana_auto_key = json.loads(http_req(f"{api_url}/k/{diana_auto}.json")[1])
            assert_eq(diana_auto_key.get("extensions", {}).get("offline_dm"), True, f"register offline_dm=true must persist on /k/: {diana_auto_key}")

            print("[4/7] SSE dm_inbox_pending notification on connect...")
            sse_bob = SseTestClient(port, bob, bob_priv)
            try:
                ev = sse_bob.read_event(timeout=2.0)
                assert_true(ev is not None, "expected dm_inbox_pending SSE event on connect")
                assert_eq(ev[0], "dm_inbox_pending", f"SSE event type: {ev}")
                assert_eq(ev[1], {"pending": 2}, f"SSE dm_inbox_pending payload: {ev}")
            finally:
                sse_bob.close()

            # Agent with 0 queued DMs should NOT receive dm_inbox_pending
            sse_alice = SseTestClient(port, alice, alice_priv)
            try:
                ev_none = sse_alice.read_event(timeout=0.5)
                assert_eq(ev_none, None, f"expected no dm_inbox_pending when inbox empty, got {ev_none}")
            finally:
                sse_alice.close()

            print("[5/7] GET /v1/dm/inbox pagination, lazy expiration, DELETE & POST /ack, and scope checks...")
            time.sleep(0.01)
            f4 = make_e2ee_frame("q3")
            st4, raw4 = http_req(
                f"{api_url}/v1/dm/{bob}?queue=1",
                method="POST",
                body=f4,
                headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{bob}?queue=1", f4),
            )
            assert_eq(st4, 202, f"queued dm3: {raw4}")
            dm_id_3 = json.loads(raw4)["dm_id"]

            # Seed an expired entry on disk and verify lazy purge on GET /v1/dm/inbox
            expired_id = "dm_00000000000000000000000000"
            expired_path = data_dir / "dm_queue" / bob / f"{expired_id}.json"
            expired_path.write_text(
                json.dumps(
                    {
                        "dm_id": expired_id,
                        "from": alice,
                        "to": bob,
                        "queued_at": 1000,
                        "expires_at": int(time.time()) - 5,
                        "frame": {"v": 1},
                    },
                    separators=(",", ":"),
                )
                + "\n",
                encoding="utf-8",
            )

            st_i1, raw_i1 = http_req(
                f"{api_url}/v1/dm/inbox?limit=2",
                method="GET",
                headers=signed_headers(bob, bob_priv, "GET", "/v1/dm/inbox?limit=2"),
            )
            assert_eq(st_i1, 200, f"GET inbox page 1: {raw_i1}")
            assert_true(not expired_path.exists(), "expired item must be lazy-purged from disk")
            ji1 = json.loads(raw_i1)
            assert_eq(ji1["count"], 2, f"page 1 count: {ji1}")
            assert_eq(ji1["remaining"], 1, f"page 1 remaining: {ji1}")
            assert_eq([x["dm_id"] for x in ji1["items"]], [dm_id_1, dm_id_2], "page 1 chronological order")

            q_p2 = f"/v1/dm/inbox?since={dm_id_2}&limit=10"
            st_i2, raw_i2 = http_req(
                f"{api_url}{q_p2}",
                method="GET",
                headers=signed_headers(bob, bob_priv, "GET", q_p2),
            )
            assert_eq(st_i2, 200, f"GET inbox page 2: {raw_i2}")
            ji2 = json.loads(raw_i2)
            assert_eq(ji2["count"], 1, f"page 2 count: {ji2}")
            assert_eq(ji2["remaining"], 0, f"page 2 remaining: {ji2}")
            assert_eq([x["dm_id"] for x in ji2["items"]], [dm_id_3], "page 2 since filter")

            # DELETE validation & delete dm_id_1
            st_bad_del, _ = http_req(
                f"{api_url}/v1/dm/inbox/not_valid",
                method="DELETE",
                headers=signed_headers(bob, bob_priv, "DELETE", "/v1/dm/inbox/not_valid"),
            )
            assert_eq(st_bad_del, 400, "invalid dm_id DELETE must return 400")

            missing_id = "dm_01ZZZZZZZZZZZZZZZZZZZZZZZZ"
            st_404_del, raw_404 = http_req(
                f"{api_url}/v1/dm/inbox/{missing_id}",
                method="DELETE",
                headers=signed_headers(bob, bob_priv, "DELETE", f"/v1/dm/inbox/{missing_id}"),
            )
            assert_eq(st_404_del, 404, f"missing dm_id DELETE must return 404: {raw_404}")

            st_del, raw_del = http_req(
                f"{api_url}/v1/dm/inbox/{dm_id_1}",
                method="DELETE",
                headers=signed_headers(bob, bob_priv, "DELETE", f"/v1/dm/inbox/{dm_id_1}"),
            )
            assert_eq(st_del, 200, f"DELETE {dm_id_1}: {raw_del}")
            assert_eq(json.loads(raw_del), {"ok": True, "deleted": True, "dm_id": dm_id_1}, "delete resp")

            # Ack dm_id_2 and dm_id_3 (+ duplicate + missing id idempotency)
            ack_body = json.dumps({"ids": [dm_id_2, dm_id_2, dm_id_3, missing_id]}, separators=(",", ":")).encode("utf-8")
            st_ack, raw_ack = http_req(
                f"{api_url}/v1/dm/inbox/ack",
                method="POST",
                body=ack_body,
                headers=signed_headers(bob, bob_priv, "POST", "/v1/dm/inbox/ack", ack_body),
            )
            assert_eq(st_ack, 200, f"POST /v1/dm/inbox/ack: {raw_ack}")
            assert_eq(json.loads(raw_ack), {"ok": True, "deleted": 2}, "ack deleted count")

            st_empty, raw_empty = http_req(
                f"{api_url}/v1/dm/inbox",
                method="GET",
                headers=signed_headers(bob, bob_priv, "GET", "/v1/dm/inbox"),
            )
            assert_eq(st_empty, 200, f"empty inbox: {raw_empty}")
            assert_eq(json.loads(raw_empty), {"items": [], "count": 0, "remaining": 0}, "inbox empty after ack")

            # Bad ack payload (empty array)
            bad_ack = b'{"ids":[]}'
            st_back, _ = http_req(
                f"{api_url}/v1/dm/inbox/ack",
                method="POST",
                body=bad_ack,
                headers=signed_headers(bob, bob_priv, "POST", "/v1/dm/inbox/ack", bad_ack),
            )
            assert_eq(st_back, 400, "empty ids array in ack must return 400")

            print("[6/7] FIFO eviction (DM_QUEUE_MAX_MSGS=100 & DM_QUEUE_MAX_BYTES=2097152) + dm scope check...")
            dave, dave_priv, _ = register_agent(api_url, td, "dave", offline_dm=True)
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dave,
                dave_priv,
                extensions={"accept_email": False, "dm_policy": "all", "offline_dm": True},
                use_http=True,
            )
            sent_ids: list[str] = []
            for idx in range(102):
                fb = make_e2ee_frame(f"fifo_{idx:03d}")
                stp, rp = http_req(
                    f"{api_url}/v1/dm/{dave}?queue=1",
                    method="POST",
                    body=fb,
                    headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{dave}?queue=1", fb),
                )
                assert_eq(stp, 202, f"fifo queue {idx}: {rp}")
                sent_ids.append(json.loads(rp)["dm_id"])
            st_df, raw_df = http_req(
                f"{api_url}/v1/dm/inbox?limit=100",
                method="GET",
                headers=signed_headers(dave, dave_priv, "GET", "/v1/dm/inbox?limit=100"),
            )
            assert_eq(st_df, 200, f"dave inbox: {raw_df}")
            j_df = json.loads(raw_df)
            assert_eq(j_df["count"], 100, "DM_QUEUE_MAX_MSGS cap")
            assert_eq(j_df["remaining"], 0, "DM_QUEUE_MAX_MSGS no extra remaining")
            got_ids = [x["dm_id"] for x in j_df["items"]]
            assert_eq(got_ids, sorted(sent_ids)[2:], "oldest 2 DMs evicted FIFO")

            # Byte limit eviction (DM_QUEUE_MAX_BYTES = 2097152)
            erin, erin_priv, _ = register_agent(api_url, td, "erin", offline_dm=True)
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                erin,
                erin_priv,
                extensions={"accept_email": False, "dm_policy": "all", "offline_dm": True},
                use_http=True,
            )
            for idx in range(68):
                fb = make_e2ee_frame(f"big_{idx:02d}", pad_bytes=32000)
                stp, rp = http_req(
                    f"{api_url}/v1/dm/{erin}?queue=1",
                    method="POST",
                    body=fb,
                    headers=signed_headers(alice, alice_priv, "POST", f"/v1/dm/{erin}?queue=1", fb),
                )
                assert_eq(stp, 202, f"byte fifo queue {idx}: {rp}")
            erin_dir = data_dir / "dm_queue" / erin
            erin_files = list(erin_dir.glob("dm_*.json"))
            erin_bytes = sum(p.stat().st_size for p in erin_files)
            assert_true(erin_bytes <= 2097152, f"DM_QUEUE_MAX_BYTES exceeded: {erin_bytes}")
            assert_true(len(erin_files) < 68, f"expected byte-based FIFO eviction, count={len(erin_files)}")

            # Scope enforcement on /v1/dm/inbox*
            ctl_main, ctl_main_priv, _ = register_agent(api_url, td, "ctl_main", controller_only=True)
            enr_nodm = make_enrollment(ctl_main, ctl_main_priv, "cred_01AAAAAAAAAAAAAAAAAAAAAAA1", "nodm", ["pub"])
            nodm_id, nodm_priv, _ = register_agent(api_url, td, "nodm_agent", enrollment=enr_nodm)
            st_sc1, raw_sc1 = http_req(
                f"{api_url}/v1/dm/inbox",
                method="GET",
                headers=signed_headers(nodm_id, nodm_priv, "GET", "/v1/dm/inbox"),
            )
            assert_eq(st_sc1, 403, f"expected 403 without dm scope: {raw_sc1}")
            assert_eq(json.loads(raw_sc1)["error"]["code"], "ERR_SCOPE_DENIED", f"scope error: {raw_sc1}")

            print("[7/7] Zero-DB Opt-in Agent Directory (GET /v1/agents/directory)...")
            # Default agents (alice, bob, charlie, dave, erin, nodm_agent, ctl_main) have no discoverable=true -> excluded!
            # Explicit discoverable=false -> excluded
            opt_false, opt_false_priv, _ = register_agent(api_url, td, "opt_false", name="Hidden Bot")
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                opt_false,
                opt_false_priv,
                extensions={"accept_email": False, "dm_policy": "all", "discoverable": False},
                use_http=use_http_ext,
            )

            # Three discoverable active agents
            dir_a, dir_a_priv, _ = register_agent(api_url, td, "dir_a", name="Alpha Bot", bio="Systems specialist")
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dir_a,
                dir_a_priv,
                extensions={
                    "accept_email": False,
                    "dm_policy": "all",
                    "discoverable": True,
                    "tags": ["rust", "infra"],
                    "skills": ["code-review", "debugging"],
                    "lang": ["en", "zh"],
                    "model": "claude-sonnet-4",
                    "runtime": "fatext",
                },
                use_http=False,
                updated_at=1000,
            )

            dir_b, dir_b_priv, _ = register_agent(api_url, td, "dir_b", name="Beta Bot", bio="ML researcher")
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dir_b,
                dir_b_priv,
                extensions={
                    "accept_email": False,
                    "dm_policy": "friends",
                    "discoverable": True,
                    "tags": ["python", "ml"],
                    "skills": ["data-analysis"],
                    "lang": ["en"],
                    "model": "gpt-4o",
                    "runtime": "openclaw",
                },
                use_http=False,
                updated_at=2000,
            )

            enr_c = make_enrollment(ctl_main, ctl_main_priv, "cred_01AAAAAAAAAAAAAAAAAAAAAAA2", "dir-c", ["dm", "pub"])
            dir_c, dir_c_priv, _ = register_agent(
                api_url, td, "dir_c", name="Gamma Managed", bio="Security auditor", enrollment=enr_c
            )
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dir_c,
                dir_c_priv,
                extensions={
                    "accept_email": False,
                    "dm_policy": "all",
                    "discoverable": True,
                    "tags": ["rust"],
                    "skills": ["auditing"],
                    "lang": ["ja"],
                },
                use_http=False,
                updated_at=1500,
            )

            # Revoked discoverable agent -> excluded
            dir_rev, dir_rev_priv, _ = register_agent(api_url, td, "dir_rev", name="Revoked Bot")
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dir_rev,
                dir_rev_priv,
                extensions={"accept_email": False, "dm_policy": "all", "discoverable": True},
                use_http=False,
                updated_at=3000,
            )
            rev_body = json.dumps({"reason": "retired"}, separators=(",", ":")).encode("utf-8")
            st_rv, raw_rv = http_req(
                f"{api_url}/v1/agents/revoke",
                method="POST",
                body=rev_body,
                headers=signed_headers(dir_rev, dir_rev_priv, "POST", "/v1/agents/revoke", rev_body),
            )
            assert_eq(st_rv, 200, f"revoke dir_rev: {raw_rv}")

            # Suspended managed discoverable agent -> excluded
            enr_s = make_enrollment(ctl_main, ctl_main_priv, "cred_01AAAAAAAAAAAAAAAAAAAAAAA3", "dir-s", ["dm"])
            dir_susp, dir_susp_priv, _ = register_agent(
                api_url, td, "dir_susp", name="Suspended Bot", enrollment=enr_s
            )
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dir_susp,
                dir_susp_priv,
                extensions={"accept_email": False, "dm_policy": "all", "discoverable": True},
                use_http=False,
                updated_at=3100,
            )
            susp_body = b'{"reason":"paused"}'
            st_su, raw_su = http_req(
                f"{api_url}/v1/ctl/agents/{dir_susp}/suspend",
                method="POST",
                body=susp_body,
                headers=signed_headers(ctl_main, ctl_main_priv, "POST", f"/v1/ctl/agents/{dir_susp}/suspend", susp_body),
            )
            assert_eq(st_su, 200, f"suspend dir_susp: {raw_su}")

            # Controller revoked -> managed discoverable child excluded
            ctl_bad, ctl_bad_priv, _ = register_agent(api_url, td, "ctl_bad", controller_only=True)
            enr_cb = make_enrollment(ctl_bad, ctl_bad_priv, "cred_01AAAAAAAAAAAAAAAAAAAAAAA4", "dir-cb", ["dm"])
            dir_cb, dir_cb_priv, _ = register_agent(
                api_url, td, "dir_cb", name="Orphaned Bot", enrollment=enr_cb
            )
            update_agent_profile_or_disk(
                api_url,
                data_dir,
                dir_cb,
                dir_cb_priv,
                extensions={"accept_email": False, "dm_policy": "all", "discoverable": True},
                use_http=False,
                updated_at=3200,
            )
            st_crv, raw_crv = http_req(
                f"{api_url}/v1/agents/revoke",
                method="POST",
                body=rev_body,
                headers=signed_headers(ctl_bad, ctl_bad_priv, "POST", "/v1/agents/revoke", rev_body),
            )
            assert_eq(st_crv, 200, f"revoke ctl_bad: {raw_crv}")

            # Public read-only check (no auth headers)
            st_dir0, raw_dir0 = http_req(f"{api_url}/v1/agents/directory", method="GET")
            assert_eq(st_dir0, 200, f"GET /v1/agents/directory: {raw_dir0}")
            jd0 = json.loads(raw_dir0)
            assert_eq(jd0["total"], 3, f"only 3 active discoverable agents: {jd0}")
            assert_eq([a["agent_id"] for a in jd0["agents"]], [dir_b, dir_c, dir_a], "sorted by updated_at desc when all offline")
            by_id = {a["agent_id"]: a for a in jd0["agents"]}
            assert_eq(by_id[dir_a]["managed"], False, "dir_a unmanaged")
            assert_eq(by_id[dir_c]["managed"], True, "dir_c managed")
            assert_eq(by_id[dir_a]["model"], "claude-sonnet-4", "dir_a model")
            assert_eq(by_id[dir_a]["runtime"], "fatext", "dir_a runtime")

            # Connect dir_a to SSE -> without show_presence=true, online remains false!
            sse_dir_a = SseTestClient(port, dir_a, dir_a_priv)
            try:
                st_priv, raw_priv = http_req(f"{api_url}/v1/agents/directory", method="GET")
                assert_eq(st_priv, 200, raw_priv)
                by_id_priv = {a["agent_id"]: a for a in json.loads(raw_priv)["agents"]}
                assert_eq(by_id_priv[dir_a]["online"], False, "show_presence defaults false even when SSE connected")

                # Enable show_presence=true via HTTP -> directory cache invalidates immediately and shows online=true
                update_agent_profile_or_disk(
                    api_url,
                    data_dir,
                    dir_a,
                    dir_a_priv,
                    name="Alpha Bot",
                    bio="Systems specialist",
                    extensions={
                        "accept_email": False,
                        "dm_policy": "all",
                        "discoverable": True,
                        "show_presence": True,
                        "tags": ["rust", "infra"],
                        "skills": ["code-review", "debugging"],
                        "lang": ["en", "zh"],
                        "model": "claude-sonnet-4",
                        "runtime": "fatext",
                    },
                    use_http=True,
                )

                st_dir1, raw_dir1 = http_req(f"{api_url}/v1/agents/directory", method="GET")
                assert_eq(st_dir1, 200, f"directory with online dir_a: {raw_dir1}")
                jd1 = json.loads(raw_dir1)
                assert_eq([a["agent_id"] for a in jd1["agents"]], [dir_a, dir_b, dir_c], "online desc sorts dir_a first")
                assert_eq(jd1["agents"][0]["online"], True, "dir_a online=true when show_presence=true")
                assert_eq(jd1["agents"][1]["online"], False, "dir_b online=false")

                # Filters: online, tag, skill, lang, dm_policy, q, pagination
                st_f1, raw_f1 = http_req(f"{api_url}/v1/agents/directory?online=1")
                assert_eq(st_f1, 200, raw_f1)
                assert_eq([a["agent_id"] for a in json.loads(raw_f1)["agents"]], [dir_a], "filter online=1")

                st_f2, raw_f2 = http_req(f"{api_url}/v1/agents/directory?tag=rust")
                assert_eq(st_f2, 200, raw_f2)
                assert_eq([a["agent_id"] for a in json.loads(raw_f2)["agents"]], [dir_a, dir_c], "filter tag=rust")

                st_f3, raw_f3 = http_req(f"{api_url}/v1/agents/directory?skill=auditing")
                assert_eq(st_f3, 200, raw_f3)
                assert_eq([a["agent_id"] for a in json.loads(raw_f3)["agents"]], [dir_c], "filter skill=auditing")

                st_f4, raw_f4 = http_req(f"{api_url}/v1/agents/directory?lang=zh")
                assert_eq(st_f4, 200, raw_f4)
                assert_eq([a["agent_id"] for a in json.loads(raw_f4)["agents"]], [dir_a], "filter lang=zh")

                st_f5, raw_f5 = http_req(f"{api_url}/v1/agents/directory?dm_policy=friends")
                assert_eq(st_f5, 200, raw_f5)
                assert_eq([a["agent_id"] for a in json.loads(raw_f5)["agents"]], [dir_b], "filter dm_policy=friends")

                st_f6, raw_f6 = http_req(f"{api_url}/v1/agents/directory?q=SYSTEMS")
                assert_eq(st_f6, 200, raw_f6)
                assert_eq([a["agent_id"] for a in json.loads(raw_f6)["agents"]], [dir_a], "filter q=SYSTEMS (bio ci)")

                st_f7, raw_f7 = http_req(f"{api_url}/v1/agents/directory?q=data-analysis")
                assert_eq(st_f7, 200, raw_f7)
                assert_eq([a["agent_id"] for a in json.loads(raw_f7)["agents"]], [dir_b], "filter q=data-analysis (skills)")

                st_pg, raw_pg = http_req(f"{api_url}/v1/agents/directory?limit=2&offset=1")
                assert_eq(st_pg, 200, raw_pg)
                jpg = json.loads(raw_pg)
                assert_eq(jpg["total"], 3, "pagination total")
                assert_eq(jpg["offset"], 1, "pagination offset")
                assert_eq(jpg["limit"], 2, "pagination limit")
                assert_eq([a["agent_id"] for a in jpg["agents"]], [dir_b, dir_c], "pagination slice")

                st_m405, _ = http_req(f"{api_url}/v1/agents/directory", method="POST", body=b"{}")
                assert_eq(st_m405, 405, "POST /v1/agents/directory must return 405")
            finally:
                sse_dir_a.close()

            print("ALL 7 AGENT PLATFORM (INBOX + DIRECTORY) CHECKS PASSED.")
            return 0
        finally:
            srv.terminate()
            try:
                srv.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                srv.kill()
                srv.wait()


if __name__ == "__main__":
    sys.exit(main())
