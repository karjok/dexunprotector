"""DexProtector ARX stream cipher used by the native string decoder.

The decoder is ``FUN_00137a58`` in the core.  A blob is laid out as::

    seed0 (u32 LE) | seed1 (u32 LE) | ciphertext

For every 8 bytes of output it runs the 27-word table through::

    w11 = ror32(w11, 8) + w12
    w11 ^= table[i]
    w12  = w11 ^ ror32(w12, 29)

and emits ``w12 || w11`` (both little-endian) as the keystream.  The ciphertext
is XORed with that stream.

The 27-word table is a build key.  It is not embedded here; callers pass the
table recovered from the build.
"""

from __future__ import annotations

import struct

MASK = 0xFFFFFFFF


def _ror(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & MASK


def keystream(seed0: int, seed1: int, length: int,
              table: list[int] | tuple[int, ...]) -> bytes:
    if len(table) != 27:
        raise ValueError("table must contain 27 u32 words")
    w12, w11 = seed0 & MASK, seed1 & MASK
    out = bytearray()
    while len(out) < length:
        for word in table:
            w11 = (_ror(w11, 8) + w12) & MASK
            w11 ^= word & MASK
            w12 = (w11 ^ _ror(w12, 29)) & MASK
        out += struct.pack("<I", w12) + struct.pack("<I", w11)
    return bytes(out[:length])


def decrypt(blob: bytes, table: list[int] | tuple[int, ...]) -> bytes:
    """Decrypt one ``seed || ciphertext`` blob."""
    if len(blob) < 8:
        raise ValueError("blob is shorter than the 8-byte seed")
    seed0, seed1 = struct.unpack_from("<II", blob, 0)
    data = blob[8:]
    stream = keystream(seed0, seed1, len(data), table)
    return bytes(a ^ b for a, b in zip(data, stream))


def table_from_hex(text: str) -> list[int]:
    raw = bytes.fromhex(text)
    if len(raw) != 108:
        raise ValueError("table must be 108 bytes")
    return list(struct.unpack("<27I", raw))
