#!/usr/bin/env python3
"""Pure-Python 3.12 reference implementations of fatext v4.0 primitives (zero third-party deps).

Covers:
  - RFC 8785 JSON Canonicalization Scheme (JCS)
  - FIPS 202 SHA3-256 / SHAKE256, 22-bit Genesis PoW & 100-bit Crockford Base32 ftx_ IDs
  - RFC 9496 ristretto255 + RFC 9380 hash_to_element, unitary Schnorr, SAG & Scoped bLSAG
  - RFC 8032 Ed25519 static release / relay registry signing & verification
  - RFC 7748 X25519 + NIST FIPS 203 ML-KEM-768 hybrid KEM
"""
from __future__ import annotations

import base64
import hashlib
import json
from typing import Any

# --- Field & Group Constants ---
P25519 = (1 << 255) - 19
L_ORDER = (1 << 252) + 27742317777372353535851937790883648493

D_ED = 37095705934669439343138083508754565189542113879843219016388785533085940283555
SQRT_M1 = 19681161376707505956807079304988542015446066515923890162744021073123829784752
SQRT_AD_MINUS_ONE = 25063068953384623474111414158702152701244531502492656460079210482610430750235
INVSQRT_A_MINUS_D = 54469307008909316920995813868745141605393597292927456921205312896311721017578
ONE_MINUS_D_SQ = 1159843021668779879193775521855586647937357759715417654439879720876111806838
D_MINUS_ONE_SQ = 40440834346308536858101042469323190826248399146238708352240133220865137265952

BY_ED = (4 * pow(5, -1, P25519)) % P25519
BX_ED = 15112221349535400772501151409588531511454012693041857206046113283949847762202
BASEPOINT = (BX_ED, BY_ED, 1, (BX_ED * BY_ED) % P25519)
IDENTITY = (0, 1, 1, 0)

CROCKFORD_LOWER = "0123456789abcdefghjkmnpqrstvwxyz"

# Deterministic repository dev/bootstrap cold key seed (32B); override via env/file in production.
DEFAULT_OFFICIAL_ED25519_SEED = hashlib.sha3_256(b"fatext-v4-official-static-release-seed-v1").digest()

# Deterministic independent C2SP-style transparency witness seeds (2-of-3 quorum).
DEFAULT_WITNESS_SEEDS: dict[str, bytes] = {
    "witness-1": hashlib.sha3_256(b"fatext-v4-independent-witness-seed-1").digest(),
    "witness-2": hashlib.sha3_256(b"fatext-v4-independent-witness-seed-2").digest(),
    "witness-3": hashlib.sha3_256(b"fatext-v4-independent-witness-seed-3").digest(),
}
DEFAULT_WITNESS_QUORUM = 2


# --- JCS & Framing ---
def jcs_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
            continue
        mask = 128
        while mask > 0 and (b & mask) == 0:
            bits += 1
            mask >>= 1
        break
    return bits


def crockford_b32_20(raw: bytes) -> str:
    acc = 0
    bits = 0
    out: list[str] = []
    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5 and len(out) < 20:
            bits -= 5
            out.append(CROCKFORD_LOWER[(acc >> bits) & 31])
    return "".join(out[:20])


def genesis_pow_digest(pk_0: bytes, created_at: int, pow_nonce: int) -> bytes:
    pre = b"fatext-v4-genesis\n" + pk_0 + created_at.to_bytes(8, "big") + pow_nonce.to_bytes(8, "big")
    return hashlib.sha3_256(pre).digest()


def derive_agent_id(pk_0: bytes, created_at: int, pow_nonce: int) -> str:
    pre = b"fatext-v4-agent-id\n" + pk_0 + created_at.to_bytes(8, "big") + pow_nonce.to_bytes(8, "big")
    dig = hashlib.sha3_256(pre).digest()
    return "ftx_" + crockford_b32_20(dig[:13])


# --- RFC 9496 ristretto255 ---
def _is_neg(x: int) -> int:
    return (x % P25519) & 1


def _ct_abs(x: int) -> int:
    x %= P25519
    return (P25519 - x) % P25519 if (x & 1) else x


def _sqrt_ratio_m1(u: int, v: int) -> tuple[bool, int]:
    u %= P25519
    v %= P25519
    r = (u * pow(v, 3, P25519) * pow((u * pow(v, 7, P25519)) % P25519, (P25519 - 5) // 8, P25519)) % P25519
    chk = (v * r * r) % P25519
    c_pos = chk == u
    c_neg = chk == (-u) % P25519
    c_negi = chk == (-u * SQRT_M1) % P25519
    if c_neg or c_negi:
        r = (r * SQRT_M1) % P25519
    return (c_pos or c_neg), _ct_abs(r)


def pt_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = ((y1 - x1) * (y2 - x2)) % P25519
    b = ((y1 + x1) * (y2 + x2)) % P25519
    c = (t1 * 2 * D_ED * t2) % P25519
    d = (2 * z1 * z2) % P25519
    e = (b - a) % P25519
    f = (d - c) % P25519
    g = (d + c) % P25519
    h = (b + a) % P25519
    return (e * f % P25519, g * h % P25519, f * g % P25519, e * h % P25519)


def pt_sub(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    return pt_add(p, ((-q[0]) % P25519, q[1], q[2], (-q[3]) % P25519))


def pt_mul(scalar: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    s = scalar % L_ORDER
    acc = IDENTITY
    addend = p
    while s > 0:
        if s & 1:
            acc = pt_add(acc, addend)
        addend = pt_add(addend, addend)
        s >>= 1
    return acc


def ristretto_encode(p: tuple[int, int, int, int]) -> bytes:
    x0, y0, z0, t0 = p
    u1 = ((z0 + y0) * (z0 - y0)) % P25519
    u2 = (x0 * y0) % P25519
    _, invsqrt = _sqrt_ratio_m1(1, u1 * u2 * u2)
    den1 = (invsqrt * u1) % P25519
    den2 = (invsqrt * u2) % P25519
    z_inv = (den1 * den2 * t0) % P25519
    ix0 = (x0 * SQRT_M1) % P25519
    iy0 = (y0 * SQRT_M1) % P25519
    ench = (den1 * INVSQRT_A_MINUS_D) % P25519
    rot = _is_neg(t0 * z_inv)
    x = iy0 if rot else x0
    y = ix0 if rot else y0
    den_inv = ench if rot else den2
    if _is_neg(x * z_inv):
        y = (-y) % P25519
    s = _ct_abs(den_inv * (z0 - y))
    return s.to_bytes(32, "little")


def ristretto_decode(b: bytes) -> tuple[int, int, int, int]:
    if len(b) != 32:
        raise ValueError("ristretto255 element must be 32 bytes")
    s = int.from_bytes(b, "little")
    if s >= P25519 or (s & 1) != 0:
        raise ValueError("non-canonical ristretto255 encoding")
    ss = (s * s) % P25519
    u1 = (1 - ss) % P25519
    u2 = (1 + ss) % P25519
    u2_sqr = (u2 * u2) % P25519
    v = (-D_ED * u1 * u1 - u2_sqr) % P25519
    ok, invsqrt = _sqrt_ratio_m1(1, v * u2_sqr)
    den_x = (invsqrt * u2) % P25519
    den_y = (invsqrt * den_x * v) % P25519
    x = _ct_abs(2 * s * den_x)
    y = (u1 * den_y) % P25519
    t = (x * y) % P25519
    if (not ok) or _is_neg(t) or y == 0:
        raise ValueError("invalid ristretto255 element")
    return (x, y, 1, t)


def ristretto_equal(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> bool:
    x1, y1, _, _ = p
    x2, y2, _, _ = q
    return ((x1 * y2 - y1 * x2) % P25519 == 0) or ((y1 * y2 - x1 * x2) % P25519 == 0)


def _elligator_map(b32: bytes) -> tuple[int, int, int, int]:
    t = (int.from_bytes(b32, "little") & ((1 << 255) - 1)) % P25519
    r = (SQRT_M1 * t * t) % P25519
    u = ((r + 1) * ONE_MINUS_D_SQ) % P25519
    v = ((-1 - r * D_ED) * (r + D_ED)) % P25519
    ok, s = _sqrt_ratio_m1(u, v)
    s_prime = (-_ct_abs(s * t)) % P25519
    s = s if ok else s_prime
    c = (P25519 - 1) if ok else r
    cap_n = (c * (r - 1) * D_MINUS_ONE_SQ - v) % P25519
    s2 = (s * s) % P25519
    w0 = (2 * s * v) % P25519
    w1 = (cap_n * SQRT_AD_MINUS_ONE) % P25519
    w2 = (1 - s2) % P25519
    w3 = (1 + s2) % P25519
    return (w0 * w3 % P25519, w2 * w1 % P25519, w1 * w3 % P25519, w0 * w2 % P25519)


def ristretto_from_uniform_bytes(b64: bytes) -> tuple[int, int, int, int]:
    if len(b64) != 64:
        raise ValueError("uniform bytes must be 64 bytes")
    return pt_add(_elligator_map(b64[:32]), _elligator_map(b64[32:]))


def ristretto_hash_to_element(dst: bytes, data: bytes) -> tuple[int, int, int, int]:
    if not dst:
        raise ValueError("empty dst")
    real_dst = hashlib.sha3_256(b"H2C-OVERSIZE-DST-" + dst).digest() if len(dst) > 255 else dst
    framed = bytes([len(real_dst)]) + real_dst + data
    u64 = hashlib.shake_256(framed).digest(64)
    return ristretto_from_uniform_bytes(u64)


# --- Unitary Schnorr over ristretto255 ---
def verify_schnorr(pk_bytes: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk_bytes) != 32 or len(sig) != 64:
        return False
    try:
        pk_pt = ristretto_decode(pk_bytes)
        if ristretto_equal(pk_pt, IDENTITY):
            return False
        r_bytes = sig[:32]
        r_pt = ristretto_decode(r_bytes)
        s = int.from_bytes(sig[32:], "little")
        if s >= L_ORDER:
            return False
    except ValueError:
        return False
    ch_wide = hashlib.shake_256(b"fatext-v4-schnorr-ch\n" + r_bytes + pk_bytes + msg).digest(64)
    c = int.from_bytes(ch_wide, "little") % L_ORDER
    lhs = pt_mul(s, BASEPOINT)
    rhs = pt_add(r_pt, pt_mul(c, pk_pt))
    return ristretto_equal(lhs, rhs)


# --- SAG & Scoped bLSAG Verification ---
def _u32_le(n: int) -> bytes:
    return (n & 0xFFFFFFFF).to_bytes(4, "little")


def _len_prefixed(b: bytes) -> bytes:
    return _u32_le(len(b)) + b


def validate_ring_pks(ring_pks: list[bytes]) -> list[tuple[int, int, int, int]]:
    if len(ring_pks) < 2 or len(ring_pks) > 256:
        raise ValueError("ring size out of bounds")
    if len(set(ring_pks)) != len(ring_pks):
        raise ValueError("duplicate public key in ring")
    pts = []
    for pk in ring_pks:
        pt = ristretto_decode(pk)
        if ristretto_equal(pt, IDENTITY):
            raise ValueError("identity element in ring")
        pts.append(pt)
    return pts


def verify_sag(ring_pks: list[bytes], msg: bytes, sig: bytes) -> bool:
    try:
        pts = validate_ring_pks(ring_pks)
    except ValueError:
        return False
    n = len(pts)
    if len(sig) != 32 * (n + 1):
        return False
    c0 = int.from_bytes(sig[:32], "little")
    if c0 >= L_ORDER:
        return False
    r_hash = hashlib.sha3_256(b"xu-ring-pks-v1" + _u32_le(n) + b"".join(ring_pks)).digest()
    c_curr = c0
    for i in range(n):
        si = int.from_bytes(sig[32 * (i + 1) : 32 * (i + 2)], "little")
        if si >= L_ORDER:
            return False
        li = pt_add(pt_mul(si, BASEPOINT), pt_mul(c_curr, pts[i]))
        l_enc = ristretto_encode(li)
        wide = hashlib.shake_256(b"xu-ring-sag-ch-v1" + r_hash + _len_prefixed(msg) + l_enc).digest(64)
        c_curr = int.from_bytes(wide, "little") % L_ORDER
    return c_curr == c0


def verify_lsag(ring_pks: list[bytes], scope: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        pts = validate_ring_pks(ring_pks)
    except ValueError:
        return False
    n = len(pts)
    if len(sig) != 32 * (n + 2):
        return False
    ki_raw = sig[:32]
    try:
        ki_pt = ristretto_decode(ki_raw)
    except ValueError:
        return False
    if ristretto_equal(ki_pt, IDENTITY):
        return False
    c0 = int.from_bytes(sig[32:64], "little")
    if c0 >= L_ORDER:
        return False
    r_hash = hashlib.sha3_256(b"xu-ring-pks-v1" + _u32_le(n) + b"".join(ring_pks)).digest()
    c_curr = c0
    for i in range(n):
        si = int.from_bytes(sig[32 * (i + 2) : 32 * (i + 3)], "little")
        if si >= L_ORDER:
            return False
        hp_i = ristretto_hash_to_element(b"xu-ring-lsag-hp-v1", _len_prefixed(scope) + ring_pks[i])
        li = pt_add(pt_mul(si, BASEPOINT), pt_mul(c_curr, pts[i]))
        ri = pt_add(pt_mul(si, hp_i), pt_mul(c_curr, ki_pt))
        buf = (
            b"xu-ring-lsag-ch-v1"
            + r_hash
            + _len_prefixed(scope)
            + ki_raw
            + _len_prefixed(msg)
            + ristretto_encode(li)
            + ristretto_encode(ri)
        )
        c_curr = int.from_bytes(hashlib.shake_256(buf).digest(64), "little") % L_ORDER
    return c_curr == c0


# --- RFC 8032 Ed25519 (Static Release & Relay Registry Cold Key) ---
def _ed_point_encode(p: tuple[int, int, int, int]) -> bytes:
    zinv = pow(p[2], P25519 - 2, P25519)
    x = (p[0] * zinv) % P25519
    y = (p[1] * zinv) % P25519
    out = bytearray(y.to_bytes(32, "little"))
    if x & 1:
        out[31] |= 0x80
    return bytes(out)


def _ed_point_decode(b: bytes) -> tuple[int, int, int, int]:
    if len(b) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    x_sign = (b[31] >> 7) & 1
    y_bytes = bytearray(b)
    y_bytes[31] &= 0x7F
    y = int.from_bytes(y_bytes, "little")
    if y >= P25519:
        raise ValueError("non-canonical Ed25519 y")
    u = (y * y - 1) % P25519
    v = (D_ED * y * y + 1) % P25519
    x = (u * pow(v, 3, P25519) * pow((u * pow(v, 7, P25519)) % P25519, (P25519 - 5) // 8, P25519)) % P25519
    vx2 = (v * x * x) % P25519
    if vx2 != u:
        if vx2 == (-u) % P25519:
            x = (x * SQRT_M1) % P25519
        else:
            raise ValueError("invalid Ed25519 point")
    if x == 0 and x_sign == 1:
        raise ValueError("negative zero x")
    if (x & 1) != x_sign:
        x = (P25519 - x) % P25519
    return (x, y, 1, (x * y) % P25519)


def _ed_clamp(h32: bytes) -> int:
    a = bytearray(h32)
    a[0] &= 248
    a[31] = (a[31] & 127) | 64
    return int.from_bytes(a, "little")


def _ed_scalarmult(k: int, p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    acc = IDENTITY
    addend = p
    n = k
    while n > 0:
        if n & 1:
            acc = pt_add(acc, addend)
        addend = pt_add(addend, addend)
        n >>= 1
    return acc


def ed25519_pubkey_from_seed(seed32: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = _ed_clamp(h[:32])
    return _ed_point_encode(_ed_scalarmult(a, BASEPOINT))


def ed25519_fingerprint(pub32: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(pub32).digest()).decode("ascii")


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed32).digest()
    a = _ed_clamp(h[:32])
    prefix = h[32:64]
    pub = _ed_point_encode(_ed_scalarmult(a, BASEPOINT))
    r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % L_ORDER
    r_enc = _ed_point_encode(_ed_scalarmult(r, BASEPOINT))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + msg).digest(), "little") % L_ORDER
    s = (r + k * a) % L_ORDER
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    s = int.from_bytes(sig64[32:64], "little")
    if s >= L_ORDER:
        return False
    try:
        a_pt = _ed_point_decode(pub32)
        r_pt = _ed_point_decode(sig64[:32])
    except ValueError:
        return False
    k = int.from_bytes(hashlib.sha512(sig64[:32] + pub32 + msg).digest(), "little") % L_ORDER
    lhs = _ed_scalarmult(s, BASEPOINT)
    rhs = pt_add(r_pt, _ed_scalarmult(k, a_pt))
    return _ed_point_encode(lhs) == _ed_point_encode(rhs)


# --- RFC 7748 X25519 + NIST FIPS 203 ML-KEM-768 ---
def x25519_scalar_mult(scalar32: bytes, point32: bytes) -> bytes:
    k_arr = bytearray(scalar32)
    k_arr[0] &= 248
    k_arr[31] = (k_arr[31] & 127) | 64
    k = int.from_bytes(k_arr, "little")
    u = int.from_bytes(point32, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3 = u, 1, 0, u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % P25519
        aa = (a * a) % P25519
        b = (x2 - z2) % P25519
        bb = (b * b) % P25519
        e = (aa - bb) % P25519
        c = (x3 + z3) % P25519
        d = (x3 - z3) % P25519
        da = (d * a) % P25519
        cb = (c * b) % P25519
        x3 = pow(da + cb, 2, P25519)
        z3 = (x1 * pow(da - cb, 2, P25519)) % P25519
        x2 = (aa * bb) % P25519
        z2 = (e * (aa + 121665 * e)) % P25519
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    res = (x2 * pow(z2, P25519 - 2, P25519)) % P25519
    return res.to_bytes(32, "little")


def check_mlkem768_ek(ek: bytes) -> bool:
    if len(ek) != 1184:
        return False
    for i in range(3 * 128):
        b0, b1, b2 = ek[3 * i], ek[3 * i + 1], ek[3 * i + 2]
        c0 = b0 | ((b1 & 15) << 8)
        c1 = (b1 >> 4) | (b2 << 4)
        if c0 >= 3329 or c1 >= 3329:
            return False
    return True
