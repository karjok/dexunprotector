"""Minimal DEX parser + interpreter for small static Java transforms.

DexProtector's inner core can delegate small per-build mixing routines to
Dalvik code stored in plain or protected DEX files (for example a byte
substitution helper in the public stub and an int mixer in a helper DEX that
calls a native method returning a 32-byte constant).  This module implements
enough of the DEX format and the common integer/array/invoke opcodes to run
those routines statically without an Android runtime.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

ACC_STATIC = 0x0008
ACC_NATIVE = 0x0100


def _u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def _u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def uleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated uleb128")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 35:
            raise ValueError("uleb128 overflow")


def _sleb128(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        shift += 7
        if not byte & 0x80:
            if shift < 32 and byte & 0x40:
                value |= -(1 << shift)
            elif shift >= 32 and byte & 0x40:
                value |= -(1 << shift)
            return value, pos


def _decode_mutf8(raw: bytes) -> str:
    raw = raw.replace(b"\xC0\x80", b"\x00")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("utf-8", "replace")


@dataclass
class Proto:
    return_type: str
    params: tuple[str, ...]


@dataclass
class MethodRef:
    class_desc: str
    name: str
    proto: Proto


@dataclass
class FieldRef:
    class_desc: str
    name: str
    type_desc: str


@dataclass
class CodeItem:
    registers_size: int
    ins_size: int
    outs_size: int
    insns: list[int]
    insns_off: int = 0


@dataclass
class MethodDef:
    dex: "DexFile"
    method_idx: int
    ref: MethodRef
    access_flags: int
    code: CodeItem | None = None


@dataclass
class ClassDef:
    dex: "DexFile"
    descriptor: str
    access_flags: int
    superclass: str | None
    methods: list[MethodDef] = field(default_factory=list)

    def find_method(self, name: str, proto: Proto | None = None):
        for method in self.methods:
            if method.ref.name != name:
                continue
            if proto is not None and (method.ref.proto.return_type != proto.return_type
                                      or method.ref.proto.params != proto.params):
                continue
            return method
        return None


class DexFile:
    def __init__(self, data: bytes):
        if data[:4] != b"dex\n":
            raise ValueError("not a DEX file")
        self.data = data
        self.strings: list[str] = []
        self.types: list[str] = []
        self.protos: list[Proto] = []
        self.fields: list[FieldRef] = []
        self.methods: list[MethodRef] = []
        self.classes: dict[str, ClassDef] = {}
        self._parse()

    def _parse(self) -> None:
        data = self.data
        string_ids_size = _u32(data, 0x38)
        string_ids_off = _u32(data, 0x3C)
        type_ids_size = _u32(data, 0x40)
        type_ids_off = _u32(data, 0x44)
        proto_ids_size = _u32(data, 0x48)
        proto_ids_off = _u32(data, 0x4C)
        field_ids_size = _u32(data, 0x50)
        field_ids_off = _u32(data, 0x54)
        method_ids_size = _u32(data, 0x58)
        method_ids_off = _u32(data, 0x5C)
        class_defs_size = _u32(data, 0x60)
        class_defs_off = _u32(data, 0x64)

        strings = []
        for index in range(string_ids_size):
            pos = _u32(data, string_ids_off + 4 * index)
            _, pos = uleb128(data, pos)
            end = data.find(b"\0", pos)
            strings.append(_decode_mutf8(data[pos:end]))
        self.strings = strings

        types = [strings[_u32(data, type_ids_off + 4 * i)]
                 for i in range(type_ids_size)]
        self.types = types

        protos = []
        for index in range(proto_ids_size):
            pos = proto_ids_off + 12 * index
            return_idx = _u32(data, pos + 4)
            params_off = _u32(data, pos + 8)
            params: list[str] = []
            if params_off:
                count = _u32(data, params_off)
                for i in range(count):
                    type_idx = _u16(data, params_off + 4 + 2 * i)
                    params.append(types[type_idx])
            protos.append(Proto(types[return_idx], tuple(params)))
        self.protos = protos

        fields = []
        for index in range(field_ids_size):
            pos = field_ids_off + 8 * index
            cls_idx = _u16(data, pos)
            type_idx = _u16(data, pos + 2)
            name_idx = _u32(data, pos + 4)
            fields.append(FieldRef(types[cls_idx], strings[name_idx], types[type_idx]))
        self.fields = fields

        methods = []
        for index in range(method_ids_size):
            pos = method_ids_off + 8 * index
            cls_idx = _u16(data, pos)
            proto_idx = _u16(data, pos + 2)
            name_idx = _u32(data, pos + 4)
            methods.append(MethodRef(types[cls_idx], strings[name_idx],
                                     protos[proto_idx]))
        self.methods = methods

        for index in range(class_defs_size):
            pos = class_defs_off + 32 * index
            class_idx = _u32(data, pos)
            access = _u32(data, pos + 4)
            superclass_idx = _u32(data, pos + 8)
            class_data_off = _u32(data, pos + 24)
            descriptor = types[class_idx]
            superclass = None
            if superclass_idx != 0xFFFFFFFF and superclass_idx < len(types):
                superclass = types[superclass_idx]
            cls = ClassDef(self, descriptor, access, superclass)
            if class_data_off:
                self._parse_class_data(cls, class_data_off)
            self.classes[descriptor] = cls

    def _parse_class_data(self, cls: ClassDef, pos: int) -> None:
        data = self.data
        counts = []
        for _ in range(4):
            value, pos = uleb128(data, pos)
            counts.append(value)
        for _ in range(counts[0] + counts[1]):
            _, pos = uleb128(data, pos)
            _, pos = uleb128(data, pos)
        for list_index, count in ((2, counts[2]), (3, counts[3])):
            method_idx = 0
            for _ in range(count):
                diff, pos = uleb128(data, pos)
                method_idx += diff
                access, pos = uleb128(data, pos)
                code_off, pos = uleb128(data, pos)
                code = self._parse_code(code_off) if code_off else None
                if method_idx >= len(self.methods):
                    continue
                ref = self.methods[method_idx]
                cls.methods.append(MethodDef(self, method_idx, ref, access, code))

    def code_bytes(self, method: MethodDef) -> bytes:
        """Return the encoded ``code_item`` bytes for ``method``."""
        if method.code is None:
            return b""
        # code_item header is 16 bytes; instructions follow and are 2-byte
        # units; try/tail sections are not needed for static transforms.
        start = method.code.insns_off - 16
        end = method.code.insns_off + 2 * len(method.code.insns)
        return self.data[start:end]

    def _parse_code(self, off: int) -> CodeItem:
        data = self.data
        registers_size, ins_size, outs_size, _tries = struct.unpack_from(
            "<HHHH", data, off
        )
        insns_size = _u32(data, off + 12)
        start = off + 16
        insns = list(struct.unpack_from("<%dH" % insns_size, data, start))
        return CodeItem(registers_size, ins_size, outs_size, insns, start)


# ---------------------------------------------------------------------------
# Dalvik interpreter


class DalvikError(RuntimeError):
    pass


class Array:
    __slots__ = ("kind", "items")

    def __init__(self, kind: str, size: int):
        self.kind = kind
        if kind in ("B", "Z"):
            self.items = [0] * size
        elif kind in ("C", "S", "I"):
            self.items = [0] * size
        elif kind in ("J",):
            self.items = [0] * size
        else:
            self.items = [None] * size

    def __len__(self):
        return len(self.items)


def _s32(value: int) -> int:
    value &= 0xFFFFFFFF
    return value - 0x100000000 if value & 0x80000000 else value


def _u32v(value: int) -> int:
    return value & 0xFFFFFFFF


def _s8(value: int) -> int:
    value &= 0xFF
    return value - 0x100 if value & 0x80 else value


def _s16(value: int) -> int:
    value &= 0xFFFF
    return value - 0x10000 if value & 0x8000 else value


def _array_kind(desc: str) -> str:
    if not desc.startswith("["):
        raise DalvikError(f"not an array type: {desc}")
    return desc[1:]


def static_byte_arrays(dex: DexFile,
                       external_dexes: list[DexFile] | None = None
                       ) -> list[tuple[FieldRef, bytes]]:
    """Execute simple ``<clinit>`` methods and return static byte[] fields."""
    out: list[tuple[FieldRef, bytes]] = []
    for cls in dex.classes.values():
        clinit = cls.find_method("<clinit>")
        if clinit is None or clinit.code is None:
            continue
        if not any((word & 0xFF) == 0x26 for word in clinit.code.insns):
            continue
        interp = Interpreter(external_dexes=external_dexes)
        try:
            interp.call_method(clinit, [], dex)
        except Exception:
            continue
        for (class_desc, field_name), value in interp.static_fields.items():
            if class_desc != cls.descriptor or not isinstance(value, Array):
                continue
            ref = next((field for field in dex.fields
                        if field.class_desc == class_desc
                        and field.name == field_name
                        and field.type_desc == "[B"), None)
            if ref is not None:
                out.append((ref, bytes(item & 0xFF for item in value.items)))
    return out


class Interpreter:
    """Execute small static Dalvik methods.

    ``resolver`` is called for invocations of methods not found in the current
    DEX: ``resolver(method_ref, args) -> result``.  Native methods are handed
    to ``native_resolver(method_ref, args)``.
    """

    def __init__(self, external_dexes: list[DexFile] | None = None,
                 native_resolver=None, resolver=None):
        self.external_dexes = external_dexes or []
        self.native_resolver = native_resolver
        self.resolver = resolver
        self.static_fields: dict[tuple[str, str], object] = {}
        self.max_steps = 2_000_000

    def find_method(self, ref: MethodRef):
        # Current DEX definitions are resolved by the caller; external lookup
        # happens here.
        for dex in self.external_dexes:
            cls = dex.classes.get(ref.class_desc)
            if cls is None:
                continue
            method = cls.find_method(ref.name, ref.proto)
            if method is not None:
                return method
        return None

    def call_method(self, method: MethodDef, args: list,
                    dex: DexFile | None = None):
        if method.code is None:
            if method.access_flags & ACC_NATIVE and self.native_resolver:
                return self.native_resolver(method.ref, args)
            if self.resolver:
                return self.resolver(method.ref, args)
            raise DalvikError(
                f"no code for {method.ref.class_desc}->{method.ref.name}"
            )
        return self._execute(dex or method.dex, method, args)

    def invoke(self, dex: DexFile, ref: MethodRef, args: list):
        local = dex.classes.get(ref.class_desc)
        if local is not None:
            method = local.find_method(ref.name, ref.proto)
            if method is not None:
                return self.call_method(method, args, dex)
        method = self.find_method(ref)
        if method is not None:
            return self.call_method(method, args, method.dex)
        if self.native_resolver and ref.class_desc and ref.name in ("wt",):
            return self.native_resolver(ref, args)
        if self.resolver:
            return self.resolver(ref, args)
        raise DalvikError(f"unresolved method {ref.class_desc}->{ref.name}")

    def _execute(self, dex: DexFile, method: MethodDef, args: list):
        code = method.code
        insns = code.insns
        regs = [0] * max(code.registers_size, 1)
        param_start = code.registers_size - code.ins_size
        reg_index = param_start
        for value in args:
            if reg_index >= len(regs):
                break
            regs[reg_index] = value
            reg_index += 1
        pc = 0
        steps = 0
        result = None
        result_object = None
        while 0 <= pc < len(insns):
            steps += 1
            if steps > self.max_steps:
                raise DalvikError("step limit exceeded")
            w0 = insns[pc]
            op = w0 & 0xFF
            aa = (w0 >> 8) & 0xFF
            a4 = (w0 >> 8) & 0xF
            b4 = (w0 >> 12) & 0xF

            def u1(off=1):
                return insns[pc + off]

            def s16(off=1):
                return _s16(insns[pc + off])

            def s32_2(off=1):
                return _s32(insns[pc + off] | (insns[pc + off + 1] << 16))

            if op == 0x00:  # nop
                pc += 1
            elif op == 0x01:  # move vA, vB
                regs[a4] = regs[b4]
                pc += 1
            elif op == 0x02:  # move/from16
                regs[aa] = regs[u1()]
                pc += 2
            elif op == 0x03:  # move/16
                regs[u1()] = regs[u1(2)]
                pc += 3
            elif op == 0x07:  # move-object
                regs[a4] = regs[b4]
                pc += 1
            elif op == 0x08:
                regs[aa] = regs[u1()]
                pc += 2
            elif op == 0x09:
                regs[u1()] = regs[u1(2)]
                pc += 3
            elif op == 0x0A:  # move-result
                regs[aa] = _s32(regs[aa]) if False else result
                pc += 1
            elif op == 0x0C:  # move-result-object
                regs[aa] = result_object
                pc += 1
            elif op == 0x0E:  # return-void
                return None
            elif op == 0x0F:  # return
                return _u32v(regs[aa])
            elif op == 0x11:  # return-object
                return regs[aa]
            elif op == 0x12:  # const/4
                regs[a4] = _u32v(_s4(b4))
                pc += 1
            elif op == 0x13:  # const/16
                regs[aa] = _u32v(s16())
                pc += 2
            elif op == 0x14:  # const
                regs[aa] = _u32v(s32_2())
                pc += 3
            elif op == 0x15:  # const/high16
                regs[aa] = _u32v(s16() << 16)
                pc += 2
            elif op == 0x1A:  # const-string
                regs[aa] = dex.strings[u1()]
                pc += 2
            elif op == 0x1B:
                regs[aa] = dex.strings[s32_2()]
                pc += 3
            elif op == 0x1F:  # check-cast
                pc += 2
            elif op == 0x21:  # array-length
                value = regs[b4]
                regs[a4] = len(value) if isinstance(value, (Array, list, bytes, bytearray)) else 0
                pc += 1
            elif op == 0x22:  # new-instance
                regs[aa] = None
                pc += 2
            elif op == 0x23:  # new-array
                size = _s32(regs[b4])
                type_desc = dex.types[u1()]
                regs[a4] = Array(_array_kind(type_desc), max(size, 0))
                pc += 2
            elif op == 0x26:  # fill-array-data
                offset = s32_2()
                target = pc + offset
                regs[aa] = self._fill_array(dex, regs[aa], insns, target,
                                            code.insns_off)
                pc += 3
            elif op == 0x28:  # goto
                offset = _s8((w0 >> 8) & 0xFF)
                pc += offset
            elif op == 0x29:  # goto/16
                pc += s16()
            elif op == 0x2A:  # goto/32
                pc += s32_2()
            elif 0x32 <= op <= 0x37:  # if-*
                offset = s16()
                x = _s32(regs[a4])
                y = _s32(regs[b4])
                take = {
                    0x32: x == y, 0x33: x != y,
                    0x34: x < y, 0x35: x >= y,
                    0x36: x > y, 0x37: x <= y,
                }[op]
                pc += offset if take else 2
            elif 0x38 <= op <= 0x3D:  # if-*z
                offset = s16()
                x = _s32(regs[aa])
                take = {
                    0x38: x == 0, 0x39: x != 0,
                    0x3A: x < 0, 0x3B: x >= 0,
                    0x3C: x > 0, 0x3D: x <= 0,
                }[op]
                pc += offset if take else 2
            elif 0x44 <= op <= 0x4A:  # aget
                arr = regs[u1() & 0xFF]
                idx = _s32(regs[(u1() >> 8) & 0xFF])
                regs[aa] = self._array_get(op, arr, idx)
                pc += 2
            elif 0x4B <= op <= 0x51:  # aput
                arg = regs[aa]
                arr = regs[u1() & 0xFF]
                idx = _s32(regs[(u1() >> 8) & 0xFF])
                self._array_put(op, arr, idx, arg)
                pc += 2
            elif 0x60 <= op <= 0x6D:  # static fields (21c)
                field_idx = u1()
                ref = dex.fields[field_idx]
                key = (ref.class_desc, ref.name)
                if op <= 0x66:  # sget*
                    value = self.static_fields.get(key)
                    if value is None:
                        value = 0 if op != 0x62 else None
                    if op == 0x64:
                        value = _u32v(_s8(value))
                    elif op == 0x65:
                        value = value & 0xFFFF
                    elif op == 0x66:
                        value = _u32v(_s16(value))
                    elif op == 0x63:
                        value = 1 if value else 0
                    regs[aa] = value
                else:  # sput*
                    value = regs[aa]
                    if op == 0x69:
                        self.static_fields[key] = value
                    elif op == 0x6B:
                        self.static_fields[key] = value & 0xFF
                    elif op == 0x6C:
                        self.static_fields[key] = value & 0xFFFF
                    elif op == 0x6D:
                        self.static_fields[key] = _s16(value)
                    elif op == 0x6A:
                        self.static_fields[key] = 1 if value else 0
                    else:
                        self.static_fields[key] = _u32v(value)
                pc += 2
            elif 0x52 <= op <= 0x5F:  # instance fields (unsupported)
                raise DalvikError(f"unsupported field opcode {op:#x}")
            elif op in (0x6E, 0x6F, 0x70, 0x71, 0x72):
                count = (w0 >> 12) & 0xF
                method_idx = u1()
                regs_word = u1(2)
                reg_list = [
                    regs_word & 0xF, (regs_word >> 4) & 0xF,
                    (regs_word >> 8) & 0xF, (regs_word >> 12) & 0xF,
                    (w0 >> 8) & 0xF,
                ][:count]
                argv = [regs[r] for r in reg_list]
                ref = dex.methods[method_idx]
                val = self.invoke(dex, ref, argv)
                if ref.proto.return_type != "V":
                    result_object = val
                    result = _u32v(val) if isinstance(val, int) else val
                pc += 3
            elif op in (0x74, 0x75, 0x76, 0x77, 0x78):
                count = aa
                method_idx = u1()
                start = u1(2)
                argv = [regs[start + i] for i in range(count)]
                ref = dex.methods[method_idx]
                val = self.invoke(dex, ref, argv)
                if ref.proto.return_type != "V":
                    result_object = val
                    result = _u32v(val) if isinstance(val, int) else val
                pc += 3
            elif 0x7B <= op <= 0x8F:  # unary ops
                src = regs[b4]
                val = self._unary(op, src)
                regs[a4] = val
                pc += 1
            elif 0x90 <= op <= 0xAF:  # binop
                x = regs[(u1()) & 0xFF]
                y = regs[(u1() >> 8) & 0xFF]
                regs[aa] = self._binop(op, x, y)
                pc += 2
            elif 0xB0 <= op <= 0xCF:  # binop/2addr
                x = regs[a4]
                y = regs[b4]
                regs[a4] = self._binop(op - 0x20, x, y)
                pc += 1
            elif 0xD0 <= op <= 0xD7:  # binop/lit16
                x = regs[a4]
                y = s16()
                if op == 0xD1:  # rsub-int
                    regs[a4] = _u32v(y - _s32(x))
                else:
                    regs[a4] = self._binop(op - 0x40, x, y)
                pc += 2
            elif 0xD8 <= op <= 0xE2:  # binop/lit8
                unit1 = u1()
                x = regs[unit1 & 0xFF]
                y = _s8((unit1 >> 8) & 0xFF)
                if op == 0xD9:  # rsub-int/lit8
                    regs[aa] = _u32v(y - _s32(x))
                else:
                    regs[aa] = self._binop(op - 0x48, x, y)
                pc += 2
            else:
                raise DalvikError(f"unsupported opcode {op:#x} at pc {pc}")
        raise DalvikError("fell off method")

    def _fill_array(self, dex, arr, insns, target, insns_off=0):
        ident = (insns[target] >> 8) & 0xFF
        if ident != 0x03:
            raise DalvikError(f"bad fill-array-data ident {ident:#x}")
        width = insns[target + 1]
        size = insns[target + 2] | (insns[target + 3] << 16)
        start = insns_off + (target + 4) * 2
        raw = dex.data[start:start + size * width]
        if width == 1:
            arr.items[:] = [byte for byte in raw[:size]]
        elif width == 2:
            vals = list(struct.unpack_from("<%dh" % size, raw))
            arr.items[:] = vals
        elif width == 4:
            vals = list(struct.unpack_from("<%di" % size, raw))
            arr.items[:] = vals
        else:
            raise DalvikError("unsupported fill-array-data width")
        return arr

    @staticmethod
    def _array_get(op, arr, idx):
        if not isinstance(arr, Array) or idx < 0 or idx >= len(arr.items):
            raise DalvikError(
                f"array read op={op:#x} idx={idx} arr={type(arr).__name__} "
                f"len={len(arr.items) if isinstance(arr, Array) else '?'}"
            )
        if op == 0x48:  # aget-byte
            return _u32v(_s8(arr.items[idx]))
        if op == 0x47:  # aget-boolean
            return 1 if arr.items[idx] else 0
        if op == 0x49:  # aget-char
            return arr.items[idx] & 0xFFFF
        if op == 0x4A:  # aget-short
            return _u32v(_s16(arr.items[idx]))
        if op in (0x44, 0x45, 0x46):
            return _u32v(arr.items[idx])
        raise DalvikError(f"unsupported array opcode {op:#x}")

    @staticmethod
    def _array_put(op, arr, idx, value):
        if not isinstance(arr, Array) or idx < 0 or idx >= len(arr.items):
            raise DalvikError(
                f"array write op={op:#x} idx={idx} arr={type(arr).__name__} "
                f"len={len(arr.items) if isinstance(arr, Array) else '?'}"
            )
        if op == 0x4F:  # aput-byte
            arr.items[idx] = value & 0xFF
        elif op == 0x4E:
            arr.items[idx] = 1 if value else 0
        elif op == 0x50:
            arr.items[idx] = value & 0xFFFF
        elif op == 0x51:
            arr.items[idx] = value & 0xFFFF
        else:
            arr.items[idx] = _u32v(value)

    @staticmethod
    def _unary(op, value):
        if op == 0x7B:  # neg-int
            return _u32v(-_s32(value))
        if op == 0x7C:  # not-int
            return _u32v(~_s32(value))
        if op == 0x8D:  # int-to-byte
            return _u32v(_s8(value))
        if op == 0x8E:  # int-to-char
            return _u32v(value & 0xFFFF)
        if op == 0x8F:  # int-to-short
            return _u32v(_s16(value))
        raise DalvikError(f"unsupported unary opcode {op:#x}")

    def _binop(self, base, x, y):
        # base is the add-int family opcode (0x90..0x9a); /2addr and literal
        # variants map onto the same base family.
        if base in (0x90, 0x94):  # handled below; 0x94 is rem-int
            pass
        sx, sy = _s32(x), _s32(y)
        if base == 0x90:  # add-int
            return _u32v(sx + sy)
        if base == 0x91:  # sub-int
            return _u32v(sx - sy)
        if base == 0x92:  # mul-int
            return _u32v(sx * sy)
        if base == 0x93:  # div-int
            if sy == 0:
                raise DalvikError("divide by zero")
            return _u32v(int(sx / sy) if (sx ^ sy) >= 0 else -((-sx) // abs(sy)))
        if base == 0x94:  # rem-int
            if sy == 0:
                raise DalvikError("remainder by zero")
            q = abs(sx) // abs(sy)
            q = -q if (sx ^ sy) < 0 else q
            return _u32v(sx - q * sy)
        if base == 0x95:  # and-int
            return _u32v(x & y)
        if base == 0x96:  # or-int
            return _u32v(x | y)
        if base == 0x97:  # xor-int
            return _u32v(x ^ y)
        if base == 0x98:  # shl-int
            return _u32v(sx << (y & 0x1F))
        if base == 0x99:  # shr-int
            return _u32v(sx >> (y & 0x1F))
        if base == 0x9A:  # ushr-int
            return _u32v(_u32v(x) >> (y & 0x1F))
        raise DalvikError(f"unsupported binop {base:#x}")


def _s4(value: int) -> int:
    return value - 0x10 if value & 0x8 else value
