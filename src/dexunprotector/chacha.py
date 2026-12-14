import struct

MASK = 0xFFFFFFFF


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def keystream(key: bytes, nonce: bytes, length: int, counter: int = 0) -> bytes:
    if len(key) != 32:
        raise ValueError("key must be 32 bytes")
    if len(nonce) != 12:
        raise ValueError("nonce must be 12 bytes")

    k = struct.unpack("<8I", key)
    nz = struct.unpack("<3I", nonce)
    const = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    out = bytearray()
    append = out.extend
    pack = struct.pack
    rotl = _rotl

    while len(out) < length:
        s0, s1, s2, s3 = const
        s4, s5, s6, s7, s8, s9, s10, s11 = k
        s12 = counter & MASK
        s13, s14, s15 = nz
        x0, x1, x2, x3, x4, x5, x6, x7 = s0, s1, s2, s3, s4, s5, s6, s7
        x8, x9, x10, x11 = s8, s9, s10, s11
        x12, x13, x14, x15 = s12, s13, s14, s15

        for _ in range(4):
            x0 = (x0 + x4) & MASK; x12 = rotl(x12 ^ x0, 16)
            x8 = (x8 + x12) & MASK; x4 = rotl(x4 ^ x8, 12)
            x0 = (x0 + x4) & MASK; x12 = rotl(x12 ^ x0, 8)
            x8 = (x8 + x12) & MASK; x4 = rotl(x4 ^ x8, 7)

            x1 = (x1 + x5) & MASK; x13 = rotl(x13 ^ x1, 16)
            x9 = (x9 + x13) & MASK; x5 = rotl(x5 ^ x9, 12)
            x1 = (x1 + x5) & MASK; x13 = rotl(x13 ^ x1, 8)
            x9 = (x9 + x13) & MASK; x5 = rotl(x5 ^ x9, 7)

            x2 = (x2 + x6) & MASK; x14 = rotl(x14 ^ x2, 16)
            x10 = (x10 + x14) & MASK; x6 = rotl(x6 ^ x10, 12)
            x2 = (x2 + x6) & MASK; x14 = rotl(x14 ^ x2, 8)
            x10 = (x10 + x14) & MASK; x6 = rotl(x6 ^ x10, 7)

            x3 = (x3 + x7) & MASK; x15 = rotl(x15 ^ x3, 16)
            x11 = (x11 + x15) & MASK; x7 = rotl(x7 ^ x11, 12)
            x3 = (x3 + x7) & MASK; x15 = rotl(x15 ^ x3, 8)
            x11 = (x11 + x15) & MASK; x7 = rotl(x7 ^ x11, 7)

            x0 = (x0 + x5) & MASK; x15 = rotl(x15 ^ x0, 16)
            x10 = (x10 + x15) & MASK; x5 = rotl(x5 ^ x10, 12)
            x0 = (x0 + x5) & MASK; x15 = rotl(x15 ^ x0, 8)
            x10 = (x10 + x15) & MASK; x5 = rotl(x5 ^ x10, 7)

            x1 = (x1 + x6) & MASK; x12 = rotl(x12 ^ x1, 16)
            x11 = (x11 + x12) & MASK; x6 = rotl(x6 ^ x11, 12)
            x1 = (x1 + x6) & MASK; x12 = rotl(x12 ^ x1, 8)
            x11 = (x11 + x12) & MASK; x6 = rotl(x6 ^ x11, 7)

            x2 = (x2 + x7) & MASK; x13 = rotl(x13 ^ x2, 16)
            x8 = (x8 + x13) & MASK; x7 = rotl(x7 ^ x8, 12)
            x2 = (x2 + x7) & MASK; x13 = rotl(x13 ^ x2, 8)
            x8 = (x8 + x13) & MASK; x7 = rotl(x7 ^ x8, 7)

            x3 = (x3 + x4) & MASK; x14 = rotl(x14 ^ x3, 16)
            x9 = (x9 + x14) & MASK; x4 = rotl(x4 ^ x9, 12)
            x3 = (x3 + x4) & MASK; x14 = rotl(x14 ^ x3, 8)
            x9 = (x9 + x14) & MASK; x4 = rotl(x4 ^ x9, 7)

        append(pack(
            "<16I",
            (x0 + s0) & MASK, (x1 + s1) & MASK, (x2 + s2) & MASK, (x3 + s3) & MASK,
            (x4 + s4) & MASK, (x5 + s5) & MASK, (x6 + s6) & MASK, (x7 + s7) & MASK,
            (x8 + s8) & MASK, (x9 + s9) & MASK, (x10 + s10) & MASK, (x11 + s11) & MASK,
            (x12 + s12) & MASK, (x13 + s13) & MASK, (x14 + s14) & MASK, (x15 + s15) & MASK,
        ))
        counter = (counter + 1) & MASK

    return bytes(out[:length])


def decrypt(key: bytes, nonce: bytes, data: bytes, counter: int = 0) -> bytes:
    from operator import xor

    return bytes(map(xor, data, keystream(key, nonce, len(data), counter)))


_SELFTEST_KEY = bytes(range(32))
_SELFTEST_NONCE = bytes(range(12))
_SELFTEST_KS = (
    "2e214501d03825e75ac476151531939d"
    "6db48e04588d91cb6cac080f87cdf6a9"
    "5c6a0245e0333a970bb8e8c373a0ca81"
    "e2592224712b8002d3aa52835df513f5"
)


def selftest() -> bool:
    return keystream(_SELFTEST_KEY, _SELFTEST_NONCE, 64).hex() == _SELFTEST_KS
