"""RFC 1321 MD5, stopped after n of 64 steps.

A full padded message at 64 steps matches hashlib.md5. After n steps the live
registers are rotated right by n mod 4, then each is added to the standard
initial value. When n is a multiple of 4 that rotation leaves the registers
in RFC named order (A, B, C, D).
"""

from __future__ import annotations

import hashlib
import math
import struct

MASK = 0xFFFFFFFF
IV = (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476)
T = [int(math.floor(abs(math.sin(i)) * (1 << 32))) & MASK for i in range(1, 65)]

_STEPS = [
    ("F", 0, 1, 2, 3, 0, 7, 1), ("F", 3, 0, 1, 2, 1, 12, 2),
    ("F", 2, 3, 0, 1, 2, 17, 3), ("F", 1, 2, 3, 0, 3, 22, 4),
    ("F", 0, 1, 2, 3, 4, 7, 5), ("F", 3, 0, 1, 2, 5, 12, 6),
    ("F", 2, 3, 0, 1, 6, 17, 7), ("F", 1, 2, 3, 0, 7, 22, 8),
    ("F", 0, 1, 2, 3, 8, 7, 9), ("F", 3, 0, 1, 2, 9, 12, 10),
    ("F", 2, 3, 0, 1, 10, 17, 11), ("F", 1, 2, 3, 0, 11, 22, 12),
    ("F", 0, 1, 2, 3, 12, 7, 13), ("F", 3, 0, 1, 2, 13, 12, 14),
    ("F", 2, 3, 0, 1, 14, 17, 15), ("F", 1, 2, 3, 0, 15, 22, 16),
    ("G", 0, 1, 2, 3, 1, 5, 17), ("G", 3, 0, 1, 2, 6, 9, 18),
    ("G", 2, 3, 0, 1, 11, 14, 19), ("G", 1, 2, 3, 0, 0, 20, 20),
    ("G", 0, 1, 2, 3, 5, 5, 21), ("G", 3, 0, 1, 2, 10, 9, 22),
    ("G", 2, 3, 0, 1, 15, 14, 23), ("G", 1, 2, 3, 0, 4, 20, 24),
    ("G", 0, 1, 2, 3, 9, 5, 25), ("G", 3, 0, 1, 2, 14, 9, 26),
    ("G", 2, 3, 0, 1, 3, 14, 27), ("G", 1, 2, 3, 0, 8, 20, 28),
    ("G", 0, 1, 2, 3, 13, 5, 29), ("G", 3, 0, 1, 2, 2, 9, 30),
    ("G", 2, 3, 0, 1, 7, 14, 31), ("G", 1, 2, 3, 0, 12, 20, 32),
    ("H", 0, 1, 2, 3, 5, 4, 33), ("H", 3, 0, 1, 2, 8, 11, 34),
    ("H", 2, 3, 0, 1, 11, 16, 35), ("H", 1, 2, 3, 0, 14, 23, 36),
    ("H", 0, 1, 2, 3, 1, 4, 37), ("H", 3, 0, 1, 2, 4, 11, 38),
    ("H", 2, 3, 0, 1, 7, 16, 39), ("H", 1, 2, 3, 0, 10, 23, 40),
    ("H", 0, 1, 2, 3, 13, 4, 41), ("H", 3, 0, 1, 2, 0, 11, 42),
    ("H", 2, 3, 0, 1, 3, 16, 43), ("H", 1, 2, 3, 0, 6, 23, 44),
    ("H", 0, 1, 2, 3, 9, 4, 45), ("H", 3, 0, 1, 2, 12, 11, 46),
    ("H", 2, 3, 0, 1, 15, 16, 47), ("H", 1, 2, 3, 0, 2, 23, 48),
    ("I", 0, 1, 2, 3, 0, 6, 49), ("I", 3, 0, 1, 2, 7, 10, 50),
    ("I", 2, 3, 0, 1, 14, 15, 51), ("I", 1, 2, 3, 0, 5, 21, 52),
    ("I", 0, 1, 2, 3, 12, 6, 53), ("I", 3, 0, 1, 2, 3, 10, 54),
    ("I", 2, 3, 0, 1, 10, 15, 55), ("I", 1, 2, 3, 0, 1, 21, 56),
    ("I", 0, 1, 2, 3, 8, 6, 57), ("I", 3, 0, 1, 2, 15, 10, 58),
    ("I", 2, 3, 0, 1, 6, 15, 59), ("I", 1, 2, 3, 0, 13, 21, 60),
    ("I", 0, 1, 2, 3, 4, 6, 61), ("I", 3, 0, 1, 2, 11, 10, 62),
    ("I", 2, 3, 0, 1, 2, 15, 63), ("I", 1, 2, 3, 0, 9, 21, 64),
]

_RFC_A5 = [
    ("", "d41d8cd98f00b204e9800998ecf8427e"),
    ("a", "0cc175b9c0f1b6a831c399e269772661"),
    ("abc", "900150983cd24fb0d6963f7d28e17f72"),
    ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
    ("abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
    (
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
        "d174ab98d277d9f5a5611c2c9f419d9f",
    ),
    (
        "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        "57edf4a22be3c955ac49da2e2107b67a",
    ),
]


def _rotl(x: int, n: int) -> int:
    x &= MASK
    return ((x << n) | (x >> (32 - n))) & MASK


def _F(x: int, y: int, z: int) -> int:
    return ((x & y) | ((~x) & z)) & MASK


def _G(x: int, y: int, z: int) -> int:
    return ((x & z) | (y & (~z))) & MASK


def _H(x: int, y: int, z: int) -> int:
    return (x ^ y ^ z) & MASK


def _I(x: int, y: int, z: int) -> int:
    return (y ^ (x | (~z))) & MASK


_FN = {"F": _F, "G": _G, "H": _H, "I": _I}


def md5_transform(block16: list[int], steps: int = 64, iv: tuple[int, int, int, int] = IV) -> tuple[int, int, int, int]:
    if not 1 <= steps <= 64:
        raise ValueError("steps must be 1..64")
    if len(block16) != 16:
        raise ValueError("block must be 16 words")
    regs = [iv[0] & MASK, iv[1] & MASK, iv[2] & MASK, iv[3] & MASK]
    for fn, ia, ib, ic, id_, k, s, ti in _STEPS[:steps]:
        aa = regs[ia]
        bb, cc, dd = regs[ib], regs[ic], regs[id_]
        total = (aa + _FN[fn](bb, cc, dd) + (block16[k] & MASK) + T[ti - 1]) & MASK
        regs[ia] = (bb + _rotl(total, s)) & MASK
    a, b, c, d = regs
    for _ in range(steps % 4):
        a, b, c, d = d, a, b, c
    return (
        (a + iv[0]) & MASK,
        (b + iv[1]) & MASK,
        (c + iv[2]) & MASK,
        (d + iv[3]) & MASK,
    )


def digest_hex(words: tuple[int, int, int, int]) -> str:
    return struct.pack("<4I", *words).hex()


def parse_block_hex(text: str) -> list[int]:
    raw = bytes.fromhex("".join(text.split()))
    if len(raw) != 64:
        raise ValueError("block must be 64 bytes")
    return list(struct.unpack("<16I", raw))


def compress_hex(block_hex: str, steps: int) -> str:
    return digest_hex(md5_transform(parse_block_hex(block_hex), steps))


def _pad(message: bytes) -> bytes:
    bit_len = len(message) * 8
    out = message + b"\x80"
    out += b"\x00" * ((56 - len(out) % 64) % 64)
    out += struct.pack("<Q", bit_len)
    return out


def md5_rfc(message: bytes) -> bytes:
    state = IV
    padded = _pad(message)
    for off in range(0, len(padded), 64):
        block = list(struct.unpack("<16I", padded[off : off + 64]))
        state = md5_transform(block, 64, state)
    return struct.pack("<4I", *state)


def selftest() -> None:
    for msg, expect in _RFC_A5:
        got = md5_rfc(msg.encode("ascii")).hex()
        lib = hashlib.md5(msg.encode("ascii")).hexdigest()
        if got != expect or got != lib:
            raise SystemExit(f"RFC A.5 fail {msg!r}: got={got} hashlib={lib}")
