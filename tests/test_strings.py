"""Unit tests for the static 17.x string layer (no app data)."""

import struct

from Crypto.Cipher import ChaCha20, ChaCha20_Poly1305

from dexunprotector import strings


def test_uleb_roundtrip():
    for value in (0, 1, 127, 128, 300, 1700, 9_563_746):
        encoded = strings.encode_uleb(value)
        decoded, pos = strings.uleb(encoded)
        assert decoded == value
        assert pos == len(encoded)


def test_java_hash():
    assert strings.java_hash("a.a") == 0x17214
    assert strings.java_hash("") == 0
    assert strings.java_hash("GET") == 70454


def test_shuffle_bijection():
    seen = {strings.shuffle(bytes([value]))[0] for value in range(256)}
    assert len(seen) == 256


_INVERSE = [0] * 256
for _value in range(256):
    _INVERSE[strings.shuffle(bytes([_value]))[0]] = _value


def _entry_blob(header: bytes, index: int, class_name: str, text: str) -> bytes:
    raw = text.encode("utf-8")
    stream = strings._entry_stream(header, index, strings.java_hash(class_name),
                                   len(raw))
    shuffled = bytes(_INVERSE[byte] for byte in raw)
    return bytes(a ^ b for a, b in zip(shuffled, stream))


def test_entry_roundtrip():
    header = bytes(index & 0xFF for index in range(66))
    index = 4242
    class_name = "com.example.Sample"
    text = "Hello, DexProtector!"
    ciphertext = _entry_blob(header, index, class_name, text)
    payload = b"\x00" * 0x84 + ciphertext
    entry = (0x84, len(ciphertext))
    assert strings.decrypt_entry(payload, entry, index, class_name, header) == text


def _table_asset(header: bytes, entries):
    table = bytearray(strings.encode_uleb(len(entries)))
    for rid, length in entries:
        table.append(rid)
        table += strings.encode_uleb(length)
    stream = ChaCha20.new(key=header[:32], nonce=header[32:44]).encrypt(
        b"\x00" * (0x40 * 5 + len(table))
    )
    ciphertext = bytes(a ^ b for a, b in zip(table, stream[64:]))
    asset = b"\x00" * 0x300 + ciphertext + b"\x11" * 16 + bytes([len(ciphertext)])
    return asset


def test_table_entries():
    header = bytes(index & 0xFF for index in range(44))
    asset = _table_asset(header, [(9, 0x20), (5, 0x80), (1, 0x40)])
    entries = strings.table_entries(asset, header)
    assert entries is not None
    assert [rid for rid, _off, _len in entries] == [9, 5, 1]
    last = entries[-1]
    assert last[1] + last[2] <= len(asset) - 0x11 - asset[-1]


def test_payload_layout():
    body = bytearray(b"\x00" * 0x84)
    body += strings.encode_uleb(3) + b"abc"
    body += strings.encode_uleb(1) + b"z"
    body += strings.encode_uleb(2) + b"hi"
    body[0x80:0x84] = struct.pack("<I", 3)
    parsed = strings.parse_payload(bytes(body))
    assert len(parsed) == 3
    assert body[0x84:0x84 + 2] == b"\x03a"


def test_find_string_table_aead():
    header = bytes(index & 0xFF for index in range(66))
    payload = bytearray(b"\x00" * 0x84)
    payload += strings.encode_uleb(0x100) + b"x" * 0x100
    payload[0x80:0x84] = struct.pack("<I", 1)
    cipher = ChaCha20_Poly1305.new(key=header[:32], nonce=header[32:44])
    ct, tag = cipher.encrypt_and_digest(bytes(payload))
    asset = b"\x00" * 200 + ct + tag
    entries = [(1, 200, len(ct) + len(tag))]
    found = strings.find_string_table(asset, entries, header)
    assert found is not None
    _offset, _length, plain, parsed = found
    assert plain == bytes(payload)
    assert parsed == [(0x86, 0x100)]
