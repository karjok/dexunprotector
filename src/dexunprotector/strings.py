"""Static recovery of DexProtector 17.x string literals.

Every byte needed for this module comes from the shipped APK:

1. the protected asset (``assets.dat`` and friends) ends with an encrypted
   resource table: ``[ciphertext][16-byte tag][u8 ciphertext_length]``;
2. one of the table entries is the encrypted string table
   (``u32 count`` at ``payload+0x80`` followed by ULEB128 lengths and
   ciphertext);
3. each ``s()`` call site passes a token that decodes to an index; the
   plaintext is AES-128-CTR over the entry with a counter word derived from
   the Java hash of the calling class name, followed by a per-byte shuffle.

The header material (table header and per-build string header) is build
specific and is supplied by :mod:`dexunprotector.derive`; this module only
implements the format and the ciphers, so it works for any build whose header
derivation is known.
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
]

_PAYLOAD_COUNT_OFFSET = 0x80
_PAYLOAD_DATA_OFFSET = 0x84
_TAG_LEN = 16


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

    The zero padding at ``payload+0x40`` selects the right resource, then the
    payload is verified with ChaCha20-Poly1305 (current builds) or with the raw
    ChaCha20 stream used by the footer-table path.
    """
    for rid, offset, length in entries:
        if length <= _TAG_LEN + 0x80:
            continue
        ciphertext = asset[offset:offset + length - _TAG_LEN]
        tag = asset[offset + length - _TAG_LEN:offset + length]
        block = _payload_block(ciphertext, header)
        if block is None:
            continue
        try:
            payload = ChaCha20_Poly1305.new(
                key=header[:32], nonce=header[32:44]
            ).decrypt_and_verify(ciphertext, tag)
        except Exception:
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
