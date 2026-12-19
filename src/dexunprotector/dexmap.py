"""Scan a decrypted DEX for DexProtector string and Hide-Access call sites.

This is the DEX-level counterpart of :mod:`dexunprotector.reconstruct`: it does
not need jadx.  For every ``invoke-static`` to the discovered string decryptor
it records the constant string argument (the encoded pool index); for every
``invoke-static`` to the discovered Hide-Access class it records the constant
``int`` index.

The result is the default ``strings.tsv`` / ``access.tsv`` written next to the
extracted DEX.
"""

from __future__ import annotations

import struct

from . import reconstruct
from .stub import _STRING, _class_data, _methods, _protos, _strings, _types

_SIZE = [1] * 256
for _lo, _hi, _units in (
    (0x02, 0x02, 2), (0x03, 0x03, 3),
    (0x05, 0x05, 2), (0x06, 0x06, 3),
    (0x08, 0x08, 2), (0x09, 0x09, 3),
    (0x13, 0x13, 2), (0x14, 0x14, 3), (0x15, 0x15, 2),
    (0x16, 0x16, 2), (0x17, 0x17, 3), (0x18, 0x18, 5), (0x19, 0x19, 2),
    (0x1A, 0x1A, 2), (0x1B, 0x1B, 3), (0x1C, 0x1C, 2),
    (0x1F, 0x20, 2), (0x22, 0x23, 2), (0x24, 0x25, 3), (0x26, 0x26, 3),
    (0x29, 0x29, 2), (0x2A, 0x2A, 3), (0x2B, 0x2C, 3),
    (0x2D, 0x31, 2), (0x32, 0x37, 2), (0x38, 0x3D, 2),
    (0x44, 0x51, 2), (0x52, 0x5F, 2), (0x60, 0x6D, 2),
    (0x6E, 0x72, 3), (0x74, 0x78, 3),
    (0x90, 0xAF, 2),
    (0xD0, 0xD7, 2), (0xD8, 0xE2, 2),
    (0xFA, 0xFB, 4), (0xFC, 0xFD, 3), (0xFE, 0xFF, 2),
):
    for _op in range(_lo, _hi + 1):
        _SIZE[_op] = _units
del _lo, _hi, _units, _op

_HIDE_TARGETS = ("I", "J")
_HIDE_PARAM = ("I", "J")


def _payload_units(ident: int, insns: tuple[int, ...], pos: int) -> int:
    if ident == 0x0100:  # packed-switch payload
        count = insns[pos + 1]
        return 4 + 2 * count
    if ident == 0x0200:  # sparse-switch payload
        count = insns[pos + 1]
        return 2 + 4 * count
    if ident == 0x0300:  # fill-array-data payload
        width = insns[pos + 1]
        count = insns[pos + 2] | (insns[pos + 3] << 16)
        total = 8 + count * width
        return ((total + 3) // 4) * 2
    return 1


def _targets(data: bytes, patterns: dict):
    strings = _strings(data)
    types = _types(data, strings)
    protos = _protos(data, types)
    methods = _methods(data, strings, types, protos)

    string_set = {tuple(item) for item in patterns.get("strings", [])}
    access_set = {tuple(item) for item in patterns.get("access", [])}

    targets: dict[int, tuple[str, str, str]] = {}
    for index, (class_name, name, ret, params) in enumerate(methods):
        if (class_name, name) in string_set and params == [_STRING] \
                and ret == _STRING:
            targets[index] = ("s", class_name, name)
        elif (class_name, name) in access_set and params \
                and params[0] in _HIDE_PARAM:
            targets[index] = ("a", class_name, name)
    return strings, methods, targets


def scan(data: bytes, patterns: dict, label: str):
    """Return ``(strings, access)`` maps found in one DEX."""
    strings, methods, targets = _targets(data, patterns)
    string_rows: dict[str, tuple] = {}
    access_rows: dict[str, tuple] = {}

    class_size = int.from_bytes(data[0x60:0x64], "little")
    class_offset = int.from_bytes(data[0x64:0x68], "little")
    if class_size * 32 + class_offset > len(data):
        return string_rows, access_rows

    for class_index in range(class_size):
        pos = class_offset + 32 * class_index
        data_off = int.from_bytes(data[pos + 24: pos + 28], "little")
        direct, virtual = _class_data(data, data_off)
        for encoded in (direct, virtual):
            previous = 0
            for diff, _access, code_off in encoded:
                previous += diff
                if code_off == 0 or previous >= len(methods):
                    continue
                code_end = code_off + 16
                if code_end > len(data):
                    continue
                insns_size = int.from_bytes(data[code_off + 12: code_off + 16], "little")
                if insns_size == 0:
                    continue
                end = code_off + 16 + insns_size * 2
                if end > len(data):
                    continue
                insns = struct.unpack_from(f"<{insns_size}H", data, code_off + 16)
                _scan_insns(
                    insns, targets, strings,
                    f"{methods[previous][0]}->{methods[previous][1]}",
                    label, string_rows, access_rows,
                )

    return string_rows, access_rows


def _scan_insns(insns, targets, strings, caller, label,
                string_rows, access_rows) -> None:
    consts: dict[int, tuple[str, int]] = {}
    total = len(insns)
    pos = 0
    while pos < total:
        unit = insns[pos]
        if unit in (0x0100, 0x0200, 0x0300):
            pos += _payload_units(unit, insns, pos)
            continue
        op = unit & 0xFF
        size = _SIZE[op]
        if pos + size > total:
            break

        if op == 0x12:  # const/4
            reg = (unit >> 8) & 0xF
            consts[reg] = ("i", (unit >> 12) & 0xF, pos)
        elif op == 0x13:  # const/16
            reg = (unit >> 8) & 0xFF
            consts[reg] = ("i", insns[pos + 1], pos)
        elif op == 0x14:  # const
            reg = (unit >> 8) & 0xFF
            consts[reg] = ("i", insns[pos + 1] | (insns[pos + 2] << 16), pos)
        elif op == 0x15:  # const/high16
            reg = (unit >> 8) & 0xFF
            consts[reg] = ("i", insns[pos + 1] << 16, pos)
        elif op == 0x1A:  # const-string
            reg = (unit >> 8) & 0xFF
            consts[reg] = ("s", insns[pos + 1], pos)
        elif op == 0x1B:  # const-string/jumbo
            reg = (unit >> 8) & 0xFF
            consts[reg] = ("s", insns[pos + 1] | (insns[pos + 2] << 16), pos)
        elif op in (0x71, 0x77):  # invoke-static, invoke-static/range
            method_index = insns[pos + 1]
            target = targets.get(method_index)
            if target is not None:
                if op == 0x71:
                    arg_count = (unit >> 12) & 0xF
                    regs = [
                        (insns[pos + 2] >> 0) & 0xF,
                        (insns[pos + 2] >> 4) & 0xF,
                        (insns[pos + 2] >> 8) & 0xF,
                        (insns[pos + 2] >> 12) & 0xF,
                        (unit >> 8) & 0xF,
                    ]
                    first = regs[0] if arg_count else None
                else:
                    first = insns[pos + 2]
                if first is not None:
                    constant = consts.get(first)
                    if constant is not None and pos - constant[2] <= 8:
                        _record(target, constant[:2], strings, caller, label,
                                string_rows, access_rows)

        pos += size


def _record(target, constant, strings, caller, label,
            string_rows, access_rows) -> None:
    kind = target[0]
    if constant is None:
        return
    value_type, value = constant
    if kind == "s" and value_type == "s":
        if value >= len(strings):
            return
        literal = strings[value]
        units = reconstruct.units_of(literal)
        placeholder = reconstruct._placeholder(units)
        if placeholder not in string_rows:
            c16, c15, i15, i32 = reconstruct._candidates(units)
            string_rows[placeholder] = (
                literal, c16, c15, i15, i32, label, caller,
            )
    elif kind == "a" and value_type == "i":
        key = str(value)
        if key not in access_rows:
            access_rows[key] = (label, caller)
