import struct

import zstandard
from Crypto.Cipher import ChaCha20_Poly1305

from .chacha import decrypt as chacha_decrypt
from .chacha import keystream

ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
DEX_MAGIC = b"dex\n03"
MAX_SIZE = 1 << 30


def _xor(data, stream):
    return bytes(a ^ b for a, b in zip(data, stream))


def find_frames(blob: bytes, header: bytes, scan_plain: bool = True) -> list[int]:
    key, nonce = header[:32], header[32:44]
    ks = keystream(key, nonce, 12)

    needles = [
        (_xor(ZSTD_MAGIC, ks[4:8]), 4),
        (_xor(ZSTD_MAGIC, ks[0:4]), 0),
        (_xor(DEX_MAGIC, ks[4:10]), 4),
        (_xor(DEX_MAGIC, ks[0:6]), 0),
    ]

    offsets = set()
    for needle, delta in needles:
        pos = blob.find(needle)
        while pos >= 0:
            if pos >= delta:
                offsets.add(pos - delta)
            pos = blob.find(needle, pos + 1)

    if scan_plain:
        for magic, delta in (
            (ZSTD_MAGIC, 0), (ZSTD_MAGIC, 4),
            (DEX_MAGIC, 0), (DEX_MAGIC, 4),
        ):
            pos = blob.find(magic)
            while pos >= 0:
                if pos >= delta:
                    offsets.add(pos - delta)
                pos = blob.find(magic, pos + 1)

    return sorted(offsets)


def _decompress(data: bytes, start: int, declared: int | None = None) -> bytes:
    decompressor = zstandard.ZstdDecompressor().decompressobj()
    out = bytearray()
    pos = start
    while pos < len(data):
        chunk = data[pos:pos + (1 << 20)]
        pos += len(chunk)
        out += decompressor.decompress(chunk)
        if decompressor.eof:
            break

    if not decompressor.eof:
        raise ValueError("incomplete zstd frame")
    if declared is not None and len(out) != declared:
        raise ValueError(f"size mismatch: {len(out)} != {declared}")
    return bytes(out)


def decrypt_frame(blob: bytes, header: bytes, offset: int,
                  max_ct: int | None = None) -> bytes:
    key, nonce = header[:32], header[32:44]
    available = len(blob) - offset
    if available <= 0:
        raise ValueError("offset outside asset")

    limit = available if max_ct is None else min(available, max_ct)
    plaintext = (
        blob[offset:offset + 4] == ZSTD_MAGIC
        or blob[offset + 4:offset + 8] == ZSTD_MAGIC
        or blob[offset:offset + 6] == DEX_MAGIC
        or blob[offset + 4:offset + 10] == DEX_MAGIC
    )

    if plaintext:
        head = blob[offset:offset + 12]
    else:
        head = chacha_decrypt(key, nonce, blob[offset:offset + 12])

    if head[0:4] == ZSTD_MAGIC:
        data = blob[offset:offset + limit]
        if not plaintext:
            data = chacha_decrypt(key, nonce, data)
        return _decompress(data, 0)

    if head[4:8] == ZSTD_MAGIC:
        declared = struct.unpack("<I", head[:4])[0]
        if not 0 < declared <= MAX_SIZE:
            raise ValueError(f"bad size 0x{declared:x}")
        window = min(limit, declared + (1 << 20))
        data = blob[offset:offset + window]
        if not plaintext:
            data = chacha_decrypt(key, nonce, data)
        return _decompress(data, 4, declared)

    start = 0 if head[0:6] == DEX_MAGIC else 4
    if head[start:start + 6] != DEX_MAGIC:
        raise ValueError("frame magic mismatch")

    data = blob[offset:offset + limit]
    if not plaintext:
        data = chacha_decrypt(key, nonce, data)
    if len(data) < start + 0x70:
        raise ValueError("incomplete DEX header")
    file_size = struct.unpack_from("<I", data, start + 0x20)[0]
    if not 0x70 <= file_size <= len(data) - start:
        raise ValueError(f"bad DEX size 0x{file_size:x}")
    return data[start:start + file_size]


def decrypt_poly_frame(blob: bytes, header: bytes, offset: int,
                       length: int) -> bytes:
    """Decrypt one DexProtector 17.x ChaCha20-Poly1305 container frame."""
    if len(header) != 0x2C:
        raise ValueError("poly header must be 44 bytes")
    if offset < 0 or length < 16 or offset + length > len(blob):
        raise ValueError("poly frame outside asset")
    cipher = ChaCha20_Poly1305.new(key=header[:32], nonce=header[32:44])
    frame = blob[offset:offset + length]
    return cipher.decrypt_and_verify(frame[:-16], frame[-16:])
