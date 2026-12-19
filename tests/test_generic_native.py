"""Offline tests for generic native/Dalvik helpers (synthetic inputs only)."""

import struct

from Crypto.Cipher import ChaCha20_Poly1305

from dexunprotector import dalvik, derive, native_chain, stub, strings


def _uleb(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        out.append(byte | (0x80 if value else 0))
        if not value:
            return bytes(out)


def _tiny_dex_with_static_bytes(payload: bytes) -> bytes:
    strings = sorted(["I", "V", "[B", "LExample;", "<clinit>", "data"])
    types = ["I", "V", "[B", "LExample;"]
    sidx = {value: index for index, value in enumerate(strings)}
    tidx = {value: index for index, value in enumerate(types)}
    string_ids_off = 0x70
    type_ids_off = string_ids_off + 4 * len(strings)
    proto_ids_off = type_ids_off + 4 * len(types)
    field_ids_off = proto_ids_off + 12
    method_ids_off = field_ids_off + 8
    class_defs_off = method_ids_off + 8
    data_off = class_defs_off + 32

    buf = bytearray(data_off)
    string_offsets = {}
    for value in strings:
        string_offsets[value] = len(buf)
        buf += _uleb(len(value)) + value.encode() + b"\0"

    units = [
        0x4012,                 # const/4 v0, 4
        0x0023, tidx["[B"],     # new-array v0, v0, [B
        0x0026, 7, 0,           # fill-array-data v0, payload at pc+7
        0x0069, 0,              # sput-object v0, LExample;->data:[B
        0x000E,                 # return-void
        0x0000,                 # padding before payload
    ]
    payload_units = list(struct.unpack(
        "<%dH" % ((len(payload) + 1) // 2),
        payload + (b"\0" if len(payload) % 2 else b""),
    ))
    units += [0x0300, 1, len(payload), 0] + payload_units
    code_off = len(buf)
    buf += struct.pack("<HHHHII", 1, 0, 0, 0, 0, len(units))
    for unit in units:
        buf += struct.pack("<H", unit)

    class_data_off = len(buf)
    buf += _uleb(1) + _uleb(0) + _uleb(1) + _uleb(0)
    buf += _uleb(0) + _uleb(8)
    buf += _uleb(0) + _uleb(8) + _uleb(code_off)

    header = bytearray(0x70)
    header[0:8] = b"dex\n035\0"
    struct.pack_into("<I", header, 32, len(buf))
    struct.pack_into("<I", header, 36, 0x70)
    struct.pack_into("<I", header, 40, 0x12345678)
    struct.pack_into("<II", header, 44, 0, 0)
    struct.pack_into("<I", header, 52, 0)
    struct.pack_into("<I", header, 56, len(strings))
    struct.pack_into("<I", header, 60, string_ids_off)
    struct.pack_into("<I", header, 64, len(types))
    struct.pack_into("<I", header, 68, type_ids_off)
    struct.pack_into("<I", header, 72, 1)
    struct.pack_into("<I", header, 76, proto_ids_off)
    struct.pack_into("<I", header, 80, 1)
    struct.pack_into("<I", header, 84, field_ids_off)
    struct.pack_into("<I", header, 88, 1)
    struct.pack_into("<I", header, 92, method_ids_off)
    struct.pack_into("<I", header, 96, 1)
    struct.pack_into("<I", header, 100, class_defs_off)
    struct.pack_into("<I", header, 104, len(buf) - data_off)
    struct.pack_into("<I", header, 108, data_off)
    buf[0:0x70] = header

    for index, value in enumerate(strings):
        struct.pack_into("<I", buf, string_ids_off + 4 * index,
                         string_offsets[value])
    for index, value in enumerate(types):
        struct.pack_into("<I", buf, type_ids_off + 4 * index, sidx[value])
    struct.pack_into("<III", buf, proto_ids_off, sidx["V"], tidx["V"], 0)
    struct.pack_into("<HHI", buf, field_ids_off, tidx["LExample;"],
                     tidx["[B"], sidx["data"])
    struct.pack_into("<HHI", buf, method_ids_off, tidx["LExample;"], 0,
                     sidx["<clinit>"])
    struct.pack_into("<IIIIIIII", buf, class_defs_off,
                     tidx["LExample;"], 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0,
                     class_data_off, 0)
    return bytes(buf)


def test_find_string_table_aead_without_zero_block():
    header = bytes(index & 0xFF for index in range(66))
    payload = bytearray(b"\x00" * 0x84)
    # Non-zero padding area: old zero-block prefilter would reject this.
    payload[0x40:0x80] = bytes(range(0x40, 0x80))
    payload += strings.encode_uleb(8) + b"abcdefgh"
    payload[0x80:0x84] = struct.pack("<I", 1)
    cipher = ChaCha20_Poly1305.new(key=header[:32], nonce=header[32:44])
    ct, tag = cipher.encrypt_and_digest(bytes(payload))
    asset = b"\x00" * 0x120 + ct + tag
    entries = [(1, 0x120, len(ct) + len(tag))]
    found = strings.find_string_table(asset, entries, header)
    assert found is not None
    _offset, _length, plain, parsed = found
    assert plain == bytes(payload)
    assert parsed == [(0x85, 8)]


def test_dalvik_static_byte_arrays():
    dex_bytes = _tiny_dex_with_static_bytes(b"\x01\x02\x03\x04")
    dex = dalvik.DexFile(dex_bytes)
    arrays = dalvik.static_byte_arrays(dex)
    assert len(arrays) == 1
    field, value = arrays[0]
    assert field.class_desc == "LExample;"
    assert field.name == "data"
    assert field.type_desc == "[B"
    assert value == b"\x01\x02\x03\x04"


def test_native_prf_helpers_match_reference():
    seed = bytes(range(32))
    label = native_chain.L1_LABEL
    assert native_chain._prf_blocks(seed, label, 64) == derive._prf(
        seed, derive._L1, 64
    )
    assert native_chain._prf_blocks(seed, None, 66) == derive._prf_no_label(
        seed, 66
    )


def test_unpack_outer_core_rejects_arm32(tmp_path):
    import pytest
    from dexunprotector import native

    data = bytearray(64)
    data[:4] = b"\x7fELF"
    data[4] = 1
    data[5] = 1
    data[18:20] = (40).to_bytes(2, "little")
    with pytest.raises(ValueError, match="armeabi-v7a.*only ELF64 AArch64"):
        native.unpack_outer_core(bytes(data))


def test_stub_strings_decode_modified_utf8():
    items = [(b"", 0), (b"\xC0\x80", 1),
             (b"\xED\xA0\x80\xED\xB0\x80", 2)]
    ids_off = 0x70
    data_off = ids_off + 4 * len(items)
    buf = bytearray(data_off)
    offsets = []
    for raw, units in items:
        offsets.append(len(buf))
        buf += bytes([units]) + raw + b"\x00"
    for index, offset in enumerate(offsets):
        struct.pack_into("<I", buf, ids_off + 4 * index, offset)
    struct.pack_into("<II", buf, 0x38, len(items), ids_off)
    assert stub._strings(bytes(buf)) == ["", "\x00", "\U00010000"]
