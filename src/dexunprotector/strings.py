"""Static recovery of DexProtector string literals.

Three shipped table/decoder layouts are supported:

* **Native handler.**  `native_chain.C1StringDecryptor` and
  `NativeStringDecryptor` emulate the shipped ARM64 ``s()`` functions in
  Unicorn for the observed C1/C2/S families.  The AEAD-sealed resource table
  is located by `find_string_table`; the native handler performs the
  caller-bound per-entry decryption.
* **17.x resource table.**  Every byte comes from the protected asset
  (``assets.dat`` and friends), which ends with an encrypted resource table:
  ``[ciphertext][16-byte tag][u8 ciphertext_length]``.  One table entry is the
  encrypted string table (``u32 count`` at ``payload+0x80`` followed by
  ULEB128 lengths and ciphertext).  Call sites pass a token that decodes to an
  index; the legacy plaintext path uses AES-128-CTR over the entry with a
  counter word derived from the Java hash of the calling class name, followed
  by a per-byte shuffle.
* **Classic ``se.dat``.**  The table stores ``u32 count`` at ``0xA0`` and
  ULEB128 length-prefixed entries at ``0xA4``.  Entries are AES-128-CTR with a
  counter built from an L3-derived key blob and the Java hash of the caller,
  followed by a different byte transform.  The text is Java modified UTF-8.

The header material and key blob are build-specific and supplied by
:mod:`dexunprotector.derive`; this module implements the formats, ciphers, and
table location logic for compatible builds.
"""

from __future__ import annotations

import struct

from Crypto.Cipher import AES, ChaCha20, ChaCha20_Poly1305

__all__ = [
    "uleb",
    "encode_uleb",
    "java_hash",
    "shuffle",
    "table_entries",
    "find_string_table",
    "parse_payload",
    "decrypt_entry",
    "decode_literal",
    "decode_mutf8",
    "classic_entries",
    "classic_decrypt_entry",
]

_PAYLOAD_COUNT_OFFSET = 0x80
_PAYLOAD_DATA_OFFSET = 0x84
_TAG_LEN = 16
_CLASSIC_COUNT_OFFSET = 0xA0
_CLASSIC_DATA_OFFSET = 0xA4


def uleb(buf: bytes, pos: int = 0) -> tuple[int, int]:
    """Read one ULEB128 value, returning ``(value, next_position)``."""
    value = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("truncated ULEB128")
        byte = buf[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 35:
            raise ValueError("ULEB128 overflow")


def encode_uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def java_hash(text: str) -> int:
    """``java.lang.String.hashCode`` over UTF-16 code units."""
    value = 0
    raw = text.encode("utf-16-le", "surrogatepass")
    for index in range(0, len(raw), 2):
        value = (31 * value + (raw[index] | (raw[index + 1] << 8))) & 0xFFFFFFFF
    return value


def shuffle(data: bytes) -> bytes:
    """The final per-byte transform (``FUN_0005dec8``)."""
    out = bytearray()
    for byte in data:
        rolled = (((byte >> 7) | (byte << 1)) + 0x1D) & 0xFF
        out.append(((rolled >> 3) | ((rolled << 5) & 0xFF)) & 0xFF)
    return bytes(out)


def _stream(key: bytes, nonce: bytes, size: int) -> bytes:
    return ChaCha20.new(key=key, nonce=nonce).encrypt(b"\0" * size)


def _valid_table(entries: list[tuple[int, int, int]], limit: int) -> bool:
    if not 1 <= len(entries) <= 1024:
        return False
    ids = [entry[0] for entry in entries]
    if len(set(ids)) != len(ids) or any(not 1 <= rid <= 255 for rid in ids):
        return False
    total = sum(entry[2] for entry in entries)
    if total > limit:
        return False
    return limit - total <= 0x1000


def table_entries(asset: bytes, header: bytes) -> list[tuple[int, int, int]] | None:
    """Decrypt the resource table stored at the end of ``asset``.

    Returns ``[(resource_id, offset, length), ...]`` or ``None`` when the
    footer does not contain a table for this header.
    """
    if len(asset) < 0x200 or len(header) != 44:
        return None
    length = asset[-1]
    if length == 0:
        return None
    start = len(asset) - 0x11 - length
    if start < 0:
        return None
    ciphertext = asset[start:len(asset) - 0x11]
    stream = _stream(header[:32], header[32:44], 0x40 * 5 + len(ciphertext))
    for block in (1, 0, 2, 3, 4):
        plain = bytes(
            a ^ b for a, b in zip(ciphertext, stream[block * 64:block * 64 + len(ciphertext)])
        )
        try:
            count, pos = uleb(plain, 0)
            if not 1 <= count <= 1024:
                continue
            entries = []
            offset = 0
            for _ in range(count):
                rid = plain[pos]
                pos += 1
                size, pos = uleb(plain, pos)
                entries.append((rid, offset, size))
                offset += size
        except (IndexError, ValueError):
            continue
        if pos == len(plain) and _valid_table(entries, start):
            return entries
    return None


def _valid_payload(payload: bytes) -> list[tuple[int, int]] | None:
    if len(payload) < _PAYLOAD_DATA_OFFSET:
        return None
    count = struct.unpack_from("<I", payload, _PAYLOAD_COUNT_OFFSET)[0]
    if not 0 < count <= 4_000_000:
        return None
    entries = []
    pos = _PAYLOAD_DATA_OFFSET
    try:
        for _ in range(count):
            length, pos = uleb(payload, pos)
            if pos + length > len(payload):
                return None
            entries.append((pos, length))
            pos += length
    except ValueError:
        return None
    if pos > len(payload):
        return None
    if any(payload[pos:]):
        return None
    return entries


def _payload_block(ciphertext: bytes, header: bytes) -> int | None:
    """Return the ChaCha block where the payload stream starts, if it looks like one.

    Every string payload has ``0x40`` zero bytes at ``0x40..0x80`` (integrity
    header followed by padding), which is a cheap and strong pre-filter.
    """
    if len(ciphertext) < _PAYLOAD_COUNT_OFFSET:
        return None
    stream = _stream(header[:32], header[32:44], 0x40 * 6)
    for block in (2, 1, 0, 3, 4):
        head = bytes(
            a ^ b for a, b in zip(ciphertext[:0x80], stream[block * 64:block * 64 + 0x80])
        )
        if head[0x40:0x80] == b"\x00" * 0x40:
            return block
    return None


def find_string_table(asset: bytes, entries: list[tuple[int, int, int]],
                      header: bytes) -> tuple[int, int, bytes, list[tuple[int, int]]] | None:
    """Return ``(offset, length, payload, payload_entries)`` for the string table.

    Current builds authenticate the payload with ChaCha20-Poly1305; older
    builds use a raw ChaCha20 stream selected by the zero padding at
    ``payload+0x40``.  Try the authenticated layout first (no structural
    prefilter is required), then fall back to the legacy stream layout.
    """
    for rid, offset, length in entries:
        if length <= _TAG_LEN + 0x80:
            continue
        ciphertext = asset[offset:offset + length - _TAG_LEN]
        tag = asset[offset + length - _TAG_LEN:offset + length]
        try:
            payload = ChaCha20_Poly1305.new(
                key=header[:32], nonce=header[32:44]
            ).decrypt_and_verify(ciphertext, tag)
            parsed = _valid_payload(payload)
            if parsed is not None:
                return offset, length, payload, parsed
        except Exception:
            pass
        block = _payload_block(ciphertext, header)
        if block is None:
            continue
        stream = _stream(header[:32], header[32:44], block * 64 + len(ciphertext))
        payload = bytes(
            a ^ b
            for a, b in zip(ciphertext, stream[block * 64:block * 64 + len(ciphertext)])
        )
        parsed = _valid_payload(payload)
        if parsed is not None:
            return offset, length, payload, parsed
    return None


def parse_payload(payload: bytes) -> list[tuple[int, int]]:
    """Parse the string table payload into ``[(ciphertext_offset, length)]``."""
    parsed = _valid_payload(payload)
    if parsed is None:
        raise ValueError("not a DexProtector string payload")
    return parsed


def decode_literal(raw: bytes) -> str:
    """Decode modified UTF-8 as produced by ``NewStringUTF``.

    Modified UTF-8 encodes U+0000 as ``C0 80`` and supplementary characters as
    two 3-byte surrogate sequences (CESU-8).  Lone surrogates become U+FFFD.
    """
    raw = raw.replace(b"\xC0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    try:
        text = raw.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")
    out: list[str] = []
    index = 0
    while index < len(text):
        code = ord(text[index])
        if 0xD800 <= code <= 0xDBFF and index + 1 < len(text):
            low = ord(text[index + 1])
            if 0xDC00 <= low <= 0xDFFF:
                out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                index += 2
                continue
            out.append("\uFFFD")
        elif 0xD800 <= code <= 0xDFFF:
            out.append("\uFFFD")
        else:
            out.append(text[index])
        index += 1
    return "".join(out)


def decode_mutf8(raw: bytes) -> str:
    """Decode Java modified UTF-8 while preserving lone surrogates.

    Unlike :func:`decode_literal`, an unpaired UTF-16 surrogate is kept as a
    surrogate code point so callers can escape it instead of silently losing
    data.  This matters for the classic table, which contains raw binary
    constants encoded as Java strings (for example DER certificates).
    """
    raw = raw.replace(b"\xC0\x80", b"\x00")
    try:
        text = raw.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError:
        text = raw.decode("utf-8", "replace")
    out: list[str] = []
    index = 0
    while index < len(text):
        code = ord(text[index])
        if 0xD800 <= code <= 0xDBFF and index + 1 < len(text):
            low = ord(text[index + 1])
            if 0xDC00 <= low <= 0xDFFF:
                out.append(chr(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00)))
                index += 2
                continue
        out.append(text[index])
        index += 1
    return "".join(out)


def classic_entries(asset: bytes) -> list[bytes]:
    """Parse the classic ``se.dat`` table into ciphertext entries.

    Layout: ``[0x00:0x20]`` integrity tag, ``[0x20:0xA0]`` build data,
    ``u32 entry_count`` at ``0xA0``, then ``entry_count`` ULEB128 lengths and
    ciphertexts starting at ``0xA4``.
    """
    if len(asset) < _CLASSIC_DATA_OFFSET:
        raise ValueError("classic string table is truncated")
    count = struct.unpack_from("<I", asset, _CLASSIC_COUNT_OFFSET)[0]
    if not 1 <= count <= 1_000_000:
        raise ValueError("classic string table has an invalid entry count")
    data = asset[_CLASSIC_DATA_OFFSET:]
    entries: list[bytes] = []
    pos = 0
    for _ in range(count):
        length, pos = uleb(data, pos)
        if pos + length > len(data):
            raise ValueError("classic string entry runs past the table")
        entries.append(data[pos:pos + length])
        pos += length
    if pos != len(data):
        raise ValueError("classic string table has trailing data")
    return entries


def classic_decrypt_entry(ciphertext: bytes, index: int, class_name: str,
                          key: bytes, a: int, b: int) -> str:
    """Decrypt one classic ``se.dat`` entry for a call site.

    The counter is ``a(4) | b(2) | index(4) | java_hash(class)(4) | 0x0100``
    (all little-endian); AES-128-CTR is followed by the classic byte
    transform ``((byte ^ 0xB0) + 0x8D) ^ 0xC4``.
    """
    if len(key) != 16:
        raise ValueError("classic string key must be 16 bytes")
    counter = (
        (a & 0xFFFFFFFF).to_bytes(4, "little")
        + (b & 0xFFFF).to_bytes(2, "little")
        + (index & 0xFFFFFFFF).to_bytes(4, "little")
        + (java_hash(class_name) & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\x00\x01"
    )
    aes = AES.new(key, AES.MODE_ECB)
    value = int.from_bytes(counter, "big")
    raw = bytearray()
    for offset in range(0, len(ciphertext), 16):
        stream = aes.encrypt(value.to_bytes(16, "big"))
        value = (value + 1) & ((1 << 128) - 1)
        raw += bytes(x ^ y for x, y in zip(ciphertext[offset:offset + 16], stream))
    plain = bytes((((byte ^ 0xB0) + 0x8D) & 0xFF) ^ 0xC4 for byte in raw)
    return decode_mutf8(plain)


def _entry_stream(header: bytes, index: int, class_hash: int, length: int) -> bytes:
    counter = (
        bytes(header[0x3C:0x40])
        + bytes(header[0x40:0x42])
        + (index & 0xFFFFFFFF).to_bytes(4, "little")
        + (class_hash & 0xFFFFFFFF).to_bytes(4, "little")
        + b"\x00\x01"
    )
    aes = AES.new(header[0x2C:0x3C], AES.MODE_ECB)
    value = int.from_bytes(counter, "big")
    out = bytearray()
    for _ in range(0, length, 16):
        out += aes.encrypt(value.to_bytes(16, "big"))
        value = (value + 1) & ((1 << 128) - 1)
    return bytes(out[:length])


def decrypt_entry(payload: bytes, entry: tuple[int, int], index: int,
                  class_name: str, header: bytes) -> str:
    """Decrypt one string entry for a call site in ``class_name``."""
    offset, length = entry
    ciphertext = payload[offset:offset + length]
    if len(ciphertext) != length:
        raise ValueError("entry outside payload")
    stream = _entry_stream(header, index, java_hash(class_name), length)
    plain = bytes(a ^ b for a, b in zip(ciphertext, stream))
    return decode_literal(shuffle(plain))


# ----------------------------------------------------------------- call sites
def call_sites(data: bytes, patterns: dict, label: str = ""):
    """Yield ``(index, caller_class_descriptor, label)`` for every call site.

    ``patterns`` comes from :func:`dexunprotector.stub.find_descriptors`.
    Duplicate tokens (same index used twice in one class) are collapsed.
    """
    from . import dexmap

    rows, _ = dexmap.scan(data, patterns, label)
    seen = set()
    for row in rows.values():
        _literal, _c16, _c15, _i15, i32, _dex, caller = row
        index = int(i32, 16)
        descriptor = caller.split("->", 1)[0]
        key = (index, descriptor)
        if key in seen:
            continue
        seen.add(key)
        yield index, descriptor, label
