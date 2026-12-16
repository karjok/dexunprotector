import struct

from Crypto.Cipher import AES

from dexunprotector import strings


def _inverse_transform(data: bytes) -> bytes:
    return bytes((((byte ^ 0xC4) - 0x8D) & 0xFF) ^ 0xB0 for byte in data)


def _encrypt_bytes(plain: bytes, index: int, class_name: str,
                   key: bytes, a: int, b: int) -> bytes:
    raw = _inverse_transform(plain)
    counter = (
        (a & 0xFFFFFFFF).to_bytes(4, "little")
        + (b & 0xFFFF).to_bytes(2, "little")
        + (index & 0xFFFFFFFF).to_bytes(4, "little")
        + (strings.java_hash(class_name) & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\x00\x01"
    )
    aes = AES.new(key, AES.MODE_ECB)
    value = int.from_bytes(counter, "big")
    out = bytearray()
    for offset in range(0, len(raw), 16):
        block = aes.encrypt(value.to_bytes(16, "big"))
        value = (value + 1) & ((1 << 128) - 1)
        out += bytes(x ^ y for x, y in zip(raw[offset:offset + 16], block))
    return bytes(out)


def test_decode_mutf8_null_and_surrogates():
    assert strings.decode_mutf8(b"\xC0\x80a") == "\x00a"
    # CESU-8 surrogate pair for U+10000.
    assert strings.decode_mutf8(b"\xED\xA0\x80\xED\xB0\x80") == "\U00010000"
    # A lone surrogate is preserved for the caller to escape.
    assert strings.decode_mutf8(b"\xED\xA0\x80") == "\uD800"


def test_classic_entries():
    first = b"first"
    second = b"second"
    asset = bytearray(0xA4)
    struct.pack_into("<I", asset, 0xA0, 2)
    asset += strings.encode_uleb(len(first)) + first
    asset += strings.encode_uleb(len(second)) + second
    assert strings.classic_entries(bytes(asset)) == [first, second]


def test_classic_decrypt_entry_roundtrip():
    key = bytes(range(16))
    a = 0x10D82D27
    b = 0x6BAD
    index = 0xDC0
    caller = "com.dexprotector.detector.envchecks.MainActivity"
    plaintext = "manualInstall"
    ciphertext = _encrypt_bytes(plaintext.encode("utf-8"), index, caller,
                                key, a, b)
    assert strings.classic_decrypt_entry(
        ciphertext, index, caller, key, a, b
    ) == plaintext


def test_classic_decrypt_entry_binary_nul():
    key = b"\x01" * 16
    a = 1
    b = 2
    index = 7
    caller = "com.example.Binary"
    # Modified UTF-8 for NUL, a lone surrogate, and ASCII x.
    plain = b"\xC0\x80\xED\xA0\x80x"
    ciphertext = _encrypt_bytes(plain, index, caller, key, a, b)
    assert strings.classic_decrypt_entry(
        ciphertext, index, caller, key, a, b
    ) == "\x00\uD800x"
