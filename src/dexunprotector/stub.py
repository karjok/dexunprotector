"""Discover DexProtector string-decryptor and Hide-Access methods.

The decrypted DEX calls into a small plaintext stub (``classes*.dex``) for two
services:

* a native ``String`` -> ``String`` method used to decrypt a string constant;
* a class of native overloads whose first argument is an ``int`` index, used
  by Hide Access.

The class/method names are build-specific (``ProtectedApp.s`` and
``LibApp.a`` in one build), so they are read from the stub DEX instead of
being hardcoded.
"""

from __future__ import annotations

import zipfile

from .strings import decode_mutf8

ACC_STATIC = 0x0008
ACC_NATIVE = 0x0100

_STRING = "Ljava/lang/String;"
_INT = "I"
_LONG = "J"


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, pos
        shift += 7
        if shift > 35:
            raise ValueError("bad uleb128")


def _strings(data: bytes) -> list[str]:
    size = int.from_bytes(data[0x38:0x3C], "little")
    offset = int.from_bytes(data[0x3C:0x40], "little")
    out: list[str] = []
    for index in range(size):
        pos = int.from_bytes(data[offset + 4 * index: offset + 4 * index + 4], "little")
        _, pos = _uleb(data, pos)
        end = data.index(b"\x00", pos)
        out.append(decode_mutf8(data[pos:end]))
    return out


def _types(data: bytes, strings: list[str]) -> list[str]:
    size = int.from_bytes(data[0x40:0x44], "little")
    offset = int.from_bytes(data[0x44:0x48], "little")
    return [
        strings[int.from_bytes(data[offset + 4 * i: offset + 4 * i + 4], "little")]
        for i in range(size)
    ]


def _protos(data: bytes, types: list[str]) -> list[tuple[str, list[str]]]:
    size = int.from_bytes(data[0x48:0x4C], "little")
    offset = int.from_bytes(data[0x4C:0x50], "little")
    out: list[tuple[str, list[str]]] = []
    for i in range(size):
        pos = offset + 12 * i
        return_type = types[int.from_bytes(data[pos + 4: pos + 8], "little")]
        params_off = int.from_bytes(data[pos + 8: pos + 12], "little")
        params: list[str] = []
        if params_off:
            count = int.from_bytes(data[params_off: params_off + 4], "little")
            for j in range(count):
                idx = int.from_bytes(
                    data[params_off + 4 + 2 * j: params_off + 6 + 2 * j], "little"
                )
                params.append(types[idx])
        out.append((return_type, params))
    return out


def _methods(data: bytes, strings: list[str], types: list[str],
             protos: list[tuple[str, list[str]]]) -> list[tuple[str, str, str, list[str]]]:
    size = int.from_bytes(data[0x58:0x5C], "little")
    offset = int.from_bytes(data[0x5C:0x60], "little")
    out = []
    for i in range(size):
        pos = offset + 8 * i
        class_idx = int.from_bytes(data[pos: pos + 2], "little")
        proto_idx = int.from_bytes(data[pos + 2: pos + 4], "little")
        name_idx = int.from_bytes(data[pos + 4: pos + 8], "little")
        return_type, params = protos[proto_idx]
        out.append((types[class_idx], strings[name_idx], return_type, params))
    return out


def _class_data(data: bytes, offset: int):
    if offset == 0:
        return [], []
    pos = offset
    sizes = []
    for _ in range(4):
        value, pos = _uleb(data, pos)
        sizes.append(value)
    for _ in range(sizes[0] + sizes[1]):
        _, pos = _uleb(data, pos)
        _, pos = _uleb(data, pos)

    def read_methods(count):
        nonlocal pos
        out = []
        for _ in range(count):
            diff, pos = _uleb(data, pos)
            access, pos = _uleb(data, pos)
            code, pos = _uleb(data, pos)
            out.append((diff, access, code))
        return out

    return read_methods(sizes[2]), read_methods(sizes[3])


def find_descriptors(apk_path) -> dict[str, list[tuple[str, str]]]:
    """Return full class descriptors for the string and Hide-Access methods.

    ``apk_path`` may be one APK or an iterable of APKs (for split sets).
    """
    paths = [apk_path] if isinstance(apk_path, str) else list(apk_path)
    string_calls: set[tuple[str, str]] = set()
    access_calls: set[tuple[str, str]] = set()

    for path in paths:
        try:
            with zipfile.ZipFile(path) as zf:
                names = sorted(
                    (name for name in zf.namelist()
                     if name.endswith(".dex") and "/" not in name),
                    key=lambda name: (len(name), name),
                )
                for name in names:
                    data = zf.read(name)
                    if data[:4] != b"dex\n":
                        continue
                    _scan(data, string_calls, access_calls)
        except (OSError, zipfile.BadZipFile, ValueError, IndexError):
            continue

    return {
        "strings": sorted(string_calls),
        "access": sorted(access_calls),
    }


def find_patterns(apk_path) -> dict[str, list[tuple[str, str]]]:
    """Return simple ``(class, method)`` names for use in jadx sources."""
    descriptors = find_descriptors(apk_path)
    return {
        "strings": sorted({(_simple(class_name), method)
                           for class_name, method in descriptors["strings"]}),
        "access": sorted({(_simple(class_name), method)
                          for class_name, method in descriptors["access"]}),
    }


def _simple(descriptor: str) -> str:
    body = descriptor[1:-1] if descriptor.startswith("L") and descriptor.endswith(";") \
        else descriptor
    return body.rsplit("/", 1)[-1]


def _scan(data: bytes, string_calls: set[tuple[str, str]],
          access_calls: set[tuple[str, str]]) -> None:
    strings = _strings(data)
    types = _types(data, strings)
    protos = _protos(data, types)
    methods = _methods(data, strings, types, protos)

    class_size = int.from_bytes(data[0x60:0x64], "little")
    class_offset = int.from_bytes(data[0x64:0x68], "little")

    for index in range(class_size):
        pos = class_offset + 32 * index
        class_idx = int.from_bytes(data[pos: pos + 4], "little")
        data_off = int.from_bytes(data[pos + 24: pos + 28], "little")
        class_descriptor = types[class_idx]
        if not class_descriptor.startswith("L"):
            continue
        simple = _simple(class_descriptor)
        direct, virtual = _class_data(data, data_off)
        found_access: list[str] = []
        for encoded in (direct, virtual):
            previous = 0
            for diff, access, _code in encoded:
                previous += diff
                if not (access & ACC_NATIVE):
                    continue
                if previous >= len(methods):
                    continue
                _cls, mname, ret, params = methods[previous]
                if params == [_STRING] and ret == _STRING:
                    string_calls.add((class_descriptor, mname))
                elif params and params[0] in (_INT, _LONG):
                    found_access.append(mname)
        if found_access:
            counts: dict[str, int] = {}
            for mname in found_access:
                counts[mname] = counts.get(mname, 0) + 1
            for mname, count in counts.items():
                if count >= 5:
                    access_calls.add((class_descriptor, mname))
