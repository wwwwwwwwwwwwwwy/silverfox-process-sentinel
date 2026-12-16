# -*- coding: utf-8 -*-
"""纯 Python Ed25519（RFC 8032）签名/验签。

只依赖标准库 hashlib，兼容 Python 3.8+ 与老 Windows。
用于离线校验更新清单：客户端只内置公钥，私钥不进入程序与仓库。
性能：单次验签约几十到一百多毫秒，自动更新场景足够。
"""

from __future__ import annotations

import hashlib

_p = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _p - 2, _p)) % _p
_I = pow(2, (_p - 1) // 4, _p)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _inv(x: int) -> int:
    return pow(x, _p - 2, _p)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_d * y * y + 1) % _p
    x = pow(xx, (_p + 3) // 8, _p)
    if (x * x - xx) % _p != 0:
        x = (x * _I) % _p
    if x % 2 != 0:
        x = _p - x
    return x


_By = 4 * _inv(5) % _p
_Bx = _xrecover(_By)
_B = (_Bx % _p, _By % _p)
_NEUTRAL = (0, 1)


def _edwards_add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    dxy = (_d * x1 * x2 * y1 * y2) % _p
    x3 = (x1 * y2 + x2 * y1) * _inv((1 + dxy) % _p) % _p
    y3 = (y1 * y2 + x1 * x2) * _inv((1 - dxy) % _p) % _p
    return (x3, y3)


def _scalarmult(P, e: int):
    e %= _L
    Q = _NEUTRAL
    R = P
    while e > 0:
        if e & 1:
            Q = _edwards_add(Q, R)
        R = _edwards_add(R, R)
        e >>= 1
    return Q


def _encodepoint(P) -> bytes:
    x, y = P
    b = bytearray(32)
    v = y
    for i in range(32):
        b[i] = v & 0xFF
        v >>= 8
    b[31] = (b[31] & 0x7F) | ((x & 1) << 7)
    return bytes(b)


def _decodepoint(s: bytes):
    if len(s) != 32:
        raise ValueError("bad point length")
    raw = int.from_bytes(s, "little")
    sign = (raw >> 255) & 1
    y = raw & ((1 << 255) - 1)
    if y >= _p:
        raise ValueError("y out of range")
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _p - x
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _p != 0:
        raise ValueError("point not on curve")
    return (x, y)


def _secret_scalar(seed: bytes):
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def publickey(seed: bytes) -> bytes:
    a, _ = _secret_scalar(seed)
    return _encodepoint(_scalarmult(_B, a))


def sign(seed: bytes, msg: bytes) -> bytes:
    a, prefix = _secret_scalar(seed)
    A = _encodepoint(_scalarmult(_B, a))
    r = int.from_bytes(_sha512(prefix + msg), "little") % _L
    R = _encodepoint(_scalarmult(_B, r))
    k = int.from_bytes(_sha512(R + A + msg), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")


def verify(pubkey: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pubkey) != 32 or len(sig) != 64:
        return False
    try:
        A = _decodepoint(pubkey)
        R = _decodepoint(sig[:32])
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        k = int.from_bytes(_sha512(sig[:32] + pubkey + msg), "little") % _L
        left = _scalarmult(_B, S)
        right = _edwards_add(R, _scalarmult(A, k))
        return _encodepoint(left) == _encodepoint(right)
    except Exception:
        return False
