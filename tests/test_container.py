import struct

import zstandard

from dexunprotector.container import decrypt_frame, find_frames

HEADER = b"\0" * 44
RAW = (b"dex container test payload " * 512)[:8192]


def test_zstd_without_size_prefix():
    frame = zstandard.ZstdCompressor().compress(RAW)
    assert decrypt_frame(frame, HEADER, 0) == RAW
    assert 0 in find_frames(frame, HEADER)


def test_zstd_with_size_prefix():
    frame = struct.pack("<I", len(RAW)) + zstandard.ZstdCompressor().compress(RAW)
    assert decrypt_frame(frame, HEADER, 0) == RAW
    assert 0 in find_frames(frame, HEADER)


def test_poly_frame_roundtrip():
    from Crypto.Cipher import ChaCha20_Poly1305

    from dexunprotector import container

    key = bytes(range(32))
    nonce = bytes(range(12))
    header = key + nonce
    blob = b"prefix" + b"payload-data"
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    sealed = cipher.encrypt(blob[6:]) + cipher.digest()
    asset = blob[:6] + sealed
    assert container.decrypt_poly_frame(asset, header, 6, len(sealed)) == blob[6:]
