import hashlib
import re
import struct
import zlib

MAGIC_PREFIX = b"dex\n03"
HEADER_SIZE = 0x70
ENDIAN_TAG = 0x12345678


def _uleb(data: bytes, offset: int, limit: int):
    value = 0
    shift = 0
    pos = offset
    while pos < limit and shift < 35:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
    return None, offset


def header_ok(data: bytes) -> bool:
    try:
        if len(data) < HEADER_SIZE:
            return False
        file_size = struct.unpack_from("<I", data, 0x20)[0]
        header_size = struct.unpack_from("<I", data, 0x24)[0]
        endian = struct.unpack_from("<I", data, 0x28)[0]
        if header_size != HEADER_SIZE or endian != ENDIAN_TAG:
            return False
        if not HEADER_SIZE <= file_size <= len(data):
            return False

        nstr, off_str = struct.unpack_from("<II", data, 0x38)
        ntype, off_type = struct.unpack_from("<II", data, 0x40)
        ncls, off_cls = struct.unpack_from("<II", data, 0x60)
        map_off = struct.unpack_from("<I", data, 0x34)[0]

        if not (0 < nstr < 5_000_000 and 0 < ntype < 2_000_000 and 0 < ncls < 1_000_000):
            return False
        for off, count, entry_size in (
            (off_str, nstr, 4), (off_type, ntype, 4), (off_cls, ncls, 32)
        ):
            if off < HEADER_SIZE or off + count * entry_size > file_size:
                return False
        if map_off < HEADER_SIZE or map_off + 4 > file_size or map_off % 4:
            return False

        count = struct.unpack_from("<I", data, map_off)[0]
        if not 3 <= count <= 64:
            return False
        prev = -1
        sections = {}
        for index in range(count):
            item_type, _, size, offset = struct.unpack_from(
                "<HHII", data, map_off + 4 + index * 12
            )
            if offset < prev:
                return False
            prev = offset
            sections.setdefault(item_type, (size, offset))
        if sections.get(0x0000) != (1, 0):
            return False
        if sections.get(0x0001) != (nstr, off_str):
            return False
        if sections.get(0x0002) != (ntype, off_type):
            return False
        if sections.get(0x0006) != (ncls, off_cls):
            return False
        if sections.get(0x1000, (0, -1))[1] != map_off:
            return False

        first_string = struct.unpack_from("<I", data, off_str)[0]
        if not HEADER_SIZE <= first_string < file_size:
            return False
        length, pos = _uleb(data, first_string, file_size)
        if length is None or pos + length > file_size:
            return False
        return True
    except (struct.error, IndexError):
        return False


def find(data: bytes) -> list[int]:
    offsets = []
    pos = 0
    while True:
        index = data.find(MAGIC_PREFIX, pos)
        if index < 0:
            return offsets
        if header_ok(data[index:]):
            offsets.append(index)
        pos = index + 1


def info(data: bytes) -> dict:
    return {
        "file_size": struct.unpack_from("<I", data, 0x20)[0],
        "strings": struct.unpack_from("<I", data, 0x38)[0],
        "types": struct.unpack_from("<I", data, 0x40)[0],
        "protos": struct.unpack_from("<I", data, 0x48)[0],
        "fields": struct.unpack_from("<I", data, 0x50)[0],
        "methods": struct.unpack_from("<I", data, 0x58)[0],
        "classes": struct.unpack_from("<I", data, 0x60)[0],
    }


def fix(data: bytes) -> bytes:
    fixed = bytearray(data)
    file_size = struct.unpack_from("<I", fixed, 0x20)[0]
    fixed = fixed[:file_size]
    fixed[8:12] = b"\x00" * 4
    fixed[12:32] = b"\x00" * 20
    fixed[12:32] = hashlib.sha1(bytes(fixed[32:])).digest()
    struct.pack_into("<I", fixed, 8, zlib.adler32(bytes(fixed[12:])) & 0xFFFFFFFF)
    return bytes(fixed)


def first_class(data: bytes) -> str | None:
    try:
        ntype, off_type = struct.unpack_from("<II", data, 0x40)
        ncls, off_cls = struct.unpack_from("<II", data, 0x60)
        nstr, off_str = struct.unpack_from("<II", data, 0x38)
        type_index = struct.unpack_from("<I", data, off_cls)[0]
        string_index = struct.unpack_from("<I", data, off_type + type_index * 4)[0]
        string_off = struct.unpack_from("<I", data, off_str + string_index * 4)[0]
        length, pos = _uleb(data, string_off, len(data))
        return data[pos:pos + length].decode("utf-8", "replace")
    except (struct.error, IndexError):
        return None


def multidex_name(descriptor: str | None) -> str | None:
    match = re.match(r"^L[0-9A-Z]{16,}/classes(\d+);$", descriptor or "")
    return f"classes{match.group(1)}" if match else None


def has_class(data: bytes, descriptor: str) -> bool:
    target = descriptor.encode()
    try:
        nstr, off_str = struct.unpack_from("<II", data, 0x38)
        ntype, off_type = struct.unpack_from("<II", data, 0x40)
        ncls, off_cls = struct.unpack_from("<II", data, 0x60)
        for index in range(ncls):
            type_index = struct.unpack_from("<I", data, off_cls + index * 32)[0]
            if type_index >= ntype:
                continue
            string_index = struct.unpack_from("<I", data, off_type + type_index * 4)[0]
            if string_index >= nstr:
                continue
            string_off = struct.unpack_from("<I", data, off_str + string_index * 4)[0]
            length, pos = _uleb(data, string_off, len(data))
            if length is not None and data[pos:pos + length] == target:
                return True
    except (struct.error, IndexError):
        return False
    return False


def has_package(data: bytes, package: str) -> bool:
    prefix = ("L" + package.replace(".", "/")).encode()
    target = prefix + b";"
    edge = prefix + b"/"
    try:
        nstr, off_str = struct.unpack_from("<II", data, 0x38)
        ntype, off_type = struct.unpack_from("<II", data, 0x40)
        ncls, off_cls = struct.unpack_from("<II", data, 0x60)
        for index in range(ncls):
            type_index = struct.unpack_from("<I", data, off_cls + index * 32)[0]
            if type_index >= ntype:
                continue
            string_index = struct.unpack_from("<I", data, off_type + type_index * 4)[0]
            if string_index >= nstr:
                continue
            string_off = struct.unpack_from("<I", data, off_str + string_index * 4)[0]
            length, pos = _uleb(data, string_off, len(data))
            if length is None:
                continue
            descriptor = data[pos:pos + length]
            if descriptor == target or descriptor.startswith(edge):
                return True
    except (struct.error, IndexError):
        return False
    return False


def has_prefix(data: bytes, prefix: bytes) -> bool:
    edge = prefix + b"/"
    target = prefix + b";"
    try:
        nstr, off_str = struct.unpack_from("<II", data, 0x38)
        ntype, off_type = struct.unpack_from("<II", data, 0x40)
        ncls, off_cls = struct.unpack_from("<II", data, 0x60)
        for index in range(ncls):
            type_index = struct.unpack_from("<I", data, off_cls + index * 32)[0]
            if type_index >= ntype:
                continue
            string_index = struct.unpack_from("<I", data, off_type + type_index * 4)[0]
            if string_index >= nstr:
                continue
            string_off = struct.unpack_from("<I", data, off_str + string_index * 4)[0]
            length, pos = _uleb(data, string_off, len(data))
            if length is None:
                continue
            descriptor = data[pos:pos + length]
            if descriptor == target or descriptor.startswith(edge):
                return True
    except (struct.error, IndexError):
        return False
    return False
