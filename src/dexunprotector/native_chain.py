"""Generic static extraction chain for DexProtector's native inner core.

Given only the APK bytes, this module:

1. unpacks the encrypted inner core from ``libdexprotector.so`` by emulating
   the outer loader (see :mod:`dexunprotector.native`),
2. discovers the PRK-ladder functions and constants from the core code,
3. reproduces the signature/resource/core PRK chain,
4. decrypts the registry index from ``assets.dat``,
5. runs the pre-dispatch Java mixing routine (key-9 DEX) with a mini Dalvik
   interpreter,
6. walks the dispatcher features and derives the 44-byte container header,
7. derives the native string-table profile and returns an emulated ``s()``
   decryptor.

Nothing here depends on a per-build constant table; code addresses, constants,
DEX classes and method bursts are discovered from the shipped artifacts.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import os
import struct
import zipfile
from dataclasses import dataclass, field

from Crypto.Cipher import AES, ChaCha20_Poly1305
from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from capstone.arm64 import (
    ARM64_OP_IMM,
    ARM64_OP_MEM,
    ARM64_OP_REG,
)

from . import apk, container, dalvik, dex, native, strings

# Dispatcher feature labels are DexProtector protocol constants (shared by
# multiple builds and DexProtector versions).
KNOWN_FEATURE_LABELS = {
    0x873552BC11E8FF0E,
    0xF9A939C6FCAE9717,
    0xE196DE1BC97AB57A,
    0x6F988B15B1F4EEF1,
    0xE5CADA586D49689A,
    0x37265C912A43CDAC,
    0x9F5ADC9EE0B3913B,
    0xA68765019986F10B,
    0xEC1AAD7D6B3AA721,
    0x298CBCC5ACDAB5A6,
    0x27673C669A996999,
    0xBF7AF9A0E99CDB51,
    0x2BAA788A8B14D435,
}

SCHEME_V2 = 0x7109871A
SCHEME_V3 = 0xF05368C0
REGISTRY_INFO = 0x5D4E7CCFF0335568
L1_LABEL = 0x873552BC11E8FF0E
L2_LABEL = 0xF9A939C6FCAE9717
L3_LABEL = 0xE196DE1BC97AB57A
RESOURCE9_LABEL = 0x3045C9C1C2460B68

_NATIVE_CACHE: dict[tuple, object] = {}


# ---------------------------------------------------------------------------
# Small ARM64 instruction analysis helpers


class _Insn:
    __slots__ = ("address", "mnemonic", "op_str", "ops", "insn")

    def __init__(self, insn):
        self.address = insn.address
        self.mnemonic = insn.mnemonic
        self.op_str = insn.op_str
        self.ops = list(insn.operands)
        self.insn = insn


class _Call:
    __slots__ = ("address", "target", "args")

    def __init__(self, address, target, args):
        self.address = address
        self.target = target
        self.args = args


_NO_DEST_PREFIXES = (
    "b", "cbz", "cbnz", "tbz", "tbnz", "cmp", "cmn", "tst", "ccmp",
    "ret", "nop", "svc", "br", "blr", "str", "stp", "stur", "sturb",
    "sturh", "sturw", "strb", "strh", "strw", "prfm",
)


def _normalize_reg(name: str) -> tuple[str, int]:
    if not name:
        return "", 64
    if name in ("sp", "wsp"):
        return "sp", 64
    if name in ("xzr", "wzr"):
        return "", 64
    if name[0] == "w" and name[1:].isdigit():
        return "x" + name[1:], 32
    if name[0] == "x" and name[1:].isdigit():
        return name, 64
    return name, 64


def _dest_register(ins: _Insn) -> tuple[str, int] | None:
    if not ins.ops or ins.ops[0].type != ARM64_OP_REG:
        return None
    if ins.mnemonic.startswith(_NO_DEST_PREFIXES):
        return None
    name = ins.insn.reg_name(ins.ops[0].reg)
    canon, bits = _normalize_reg(name)
    return (canon, bits) if canon else None


class _Tracker:
    """Linear register-value tracker for a small ARM64 instruction window.

    Values are one of ``("addr", offset)``, ``("imm", value)`` or
    ``("sp", offset)``.  Memory loads are remembered as gate addresses when the
    base register holds an image address.
    """

    def __init__(self, raw: bytes):
        self.raw = raw
        self.values: dict[str, tuple[str, int]] = {}
        self.loads: dict[str, int] = {}
        self.events: list[tuple] = []

    def reset_caller(self) -> None:
        for i in range(19):
            key = f"x{i}"
            self.values.pop(key, None)
            self.loads.pop(key, None)

    def step(self, ins: _Insn):
        addr = ins.address
        m = ins.mnemonic
        ops = ins.ops
        raw_word = struct.unpack_from("<I", self.raw, addr)[0] \
            if addr + 4 <= len(self.raw) else 0

        # Move-wide immediate accumulation.
        if m in ("mov", "movz") and len(ops) == 2 \
                and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_IMM:
            name = ins.insn.reg_name(ops[0].reg)
            canon, bits = _normalize_reg(name)
            if canon:
                imm = ops[1].imm
                if bits == 32:
                    imm &= 0xFFFFFFFF
                    self.values[canon] = ("imm", imm)
                elif m == "movz" and "lsl #" in ins.op_str:
                    try:
                        shift = int(ins.op_str.rsplit("lsl #", 1)[1], 0)
                    except ValueError:
                        shift = 0
                    self.values[canon] = ("imm", (imm << shift) & 0xFFFFFFFFFFFFFFFF)
                else:
                    self.values[canon] = ("imm", imm & 0xFFFFFFFFFFFFFFFF)
                self.loads.pop(canon, None)
                self.events.append(("const", addr, canon, self.values[canon][1]))
            return

        if m == "movn" and len(ops) == 2 and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_IMM:
            name = ins.insn.reg_name(ops[0].reg)
            canon, bits = _normalize_reg(name)
            if canon:
                hw = (raw_word >> 21) & 3
                imm = (ops[1].imm << (hw * 16)) & 0xFFFFFFFFFFFFFFFF
                mask = 0xFFFFFFFF if bits == 32 else 0xFFFFFFFFFFFFFFFF
                val = (~imm) & mask
                self.values[canon] = ("imm", val)
                self.loads.pop(canon, None)
                self.events.append(("const", addr, canon, val))
            return

        if m == "movk" and len(ops) == 2 and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_IMM:
            name = ins.insn.reg_name(ops[0].reg)
            canon, bits = _normalize_reg(name)
            if canon:
                hw = (raw_word >> 21) & 3
                shift = hw * 16
                imm = ops[1].imm & 0xFFFF
                old = self.values.get(canon, ("imm", 0))[1]
                if bits == 32:
                    val = (old & ~(0xFFFF << shift)) | (imm << shift)
                    val &= 0xFFFFFFFF
                else:
                    val = (old & ~(0xFFFF << shift)) | (imm << shift)
                    val &= 0xFFFFFFFFFFFFFFFF
                self.values[canon] = ("imm", val)
                self.loads.pop(canon, None)
                self.events.append(("const", addr, canon, val))
            return

        # Addresses.
        if m in ("adr", "adrp") and len(ops) == 2 \
                and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_IMM:
            name = ins.insn.reg_name(ops[0].reg)
            canon, _ = _normalize_reg(name)
            if canon:
                self.values[canon] = ("addr", ops[1].imm)
                self.loads.pop(canon, None)
            return

        # Register moves (including SP).
        if m in ("mov", "orr") and len(ops) == 2 and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_REG:
            dname = ins.insn.reg_name(ops[0].reg)
            sname = ins.insn.reg_name(ops[1].reg)
            dcanon, dbits = _normalize_reg(dname)
            scanon, sbits = _normalize_reg(sname)
            if dcanon:
                if scanon == "sp":
                    self.values[dcanon] = ("sp", 0)
                elif scanon in self.values:
                    kind, val = self.values[scanon]
                    if dbits == 32 and kind == "imm":
                        val &= 0xFFFFFFFF
                    self.values[dcanon] = (kind, val)
                else:
                    self.values.pop(dcanon, None)
                if dcanon in self.loads and scanon != dcanon:
                    self.loads.pop(dcanon, None)
            return

        # ADD/SUB immediate.
        if m in ("add", "sub") and len(ops) == 3 \
                and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_REG \
                and ops[2].type == ARM64_OP_IMM:
            dname = ins.insn.reg_name(ops[0].reg)
            sname = ins.insn.reg_name(ops[1].reg)
            dcanon, dbits = _normalize_reg(dname)
            scanon, _ = _normalize_reg(sname)
            imm = ops[2].imm
            if m == "sub":
                imm = -imm
            if dcanon:
                if scanon in self.values:
                    kind, val = self.values[scanon]
                    if kind == "sp":
                        self.values[dcanon] = ("sp", val + imm)
                    elif kind == "addr":
                        self.values[dcanon] = ("addr", val + imm)
                    else:
                        nv = val + imm
                        if dbits == 32:
                            nv &= 0xFFFFFFFF
                        else:
                            nv &= 0xFFFFFFFFFFFFFFFF
                        self.values[dcanon] = ("imm", nv)
                elif scanon == "sp":
                    self.values[dcanon] = ("sp", imm)
                else:
                    self.values.pop(dcanon, None)
                self.loads.pop(dcanon, None)
            return

        # Memory reads: record address when base is a known image address.
        if m in ("ldr", "ldrb", "ldrh", "ldrsw", "ldrsb", "ldrsh") \
                and len(ops) >= 2 and ops[0].type == ARM64_OP_REG \
                and ops[1].type == ARM64_OP_MEM:
            dname = ins.insn.reg_name(ops[0].reg)
            dcanon, _ = _normalize_reg(dname)
            mem = ops[1].mem
            bname = ins.insn.reg_name(mem.base) if mem.base else ""
            bcanon, _ = _normalize_reg(bname)
            base_val = self.values.get(bcanon) if bcanon else None
            if dcanon:
                self.values.pop(dcanon, None)
                if base_val and base_val[0] == "addr":
                    gate = base_val[1] + mem.disp
                    self.loads[dcanon] = gate
                    self.events.append(("load", addr, dcanon, gate))
                else:
                    self.loads.pop(dcanon, None)
            return

        # Tests on loaded gate bytes.
        if m in ("tbz", "tbnz") and len(ops) >= 2 \
                and ops[0].type == ARM64_OP_REG:
            name = ins.insn.reg_name(ops[0].reg)
            canon, _ = _normalize_reg(name)
            if canon in self.loads:
                bit = ops[1].imm if ops[1].type == ARM64_OP_IMM else 0
                self.events.append(("gate", addr, self.loads[canon], bit,
                                    m == "tbz"))
            return

        # Calls.
        if m == "bl" and ops and ops[0].type == ARM64_OP_IMM:
            args = {f"x{i}": self.values.get(f"x{i}") for i in range(8)}
            self.events.append(_Call(addr, ops[0].imm, args))
            self.reset_caller()
            return
        if m == "blr":
            self.events.append(_Call(addr, None, {}))
            self.reset_caller()
            return

        # Stores do not write a register.
        if m.startswith(("str", "stp", "stur")):
            return

        # Any other instruction is treated as writing its first register operand.
        dest = _dest_register(ins)
        if dest:
            canon, _ = dest
            self.values.pop(canon, None)
            self.loads.pop(canon, None)


class _Analyzer:
    def __init__(self, core: native.InnerCore):
        self.core = core
        self.raw = core.raw
        self.text_len = (self.raw[0x17] | (self.raw[0x1D] << 8)
                         | (self.raw[0x25] << 16))
        if not 0x10000 <= self.text_len <= len(self.raw):
            self.text_len = min(len(self.raw), 0x80000)
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
        md.detail = True
        md.skipdata = True
        self.insns: list[_Insn] = []
        for insn in md.disasm(self.raw[:self.text_len], 0):
            try:
                # Force access to operands while still inside the guard; data
                # pseudo-instructions in skipdata mode raise here.
                _ = insn.mnemonic
                _ = insn.op_str
                _ = list(insn.operands)
            except Exception:
                continue
            self.insns.append(_Insn(insn))
        self.addrs = [item.address for item in self.insns]

    def window(self, start: int, length: int) -> list[_Insn]:
        lo = bisect.bisect_left(self.addrs, start)
        hi = bisect.bisect_left(self.addrs, start + length)
        return self.insns[lo:hi]

    def function_start(self, addr: int) -> int:
        idx = bisect.bisect_right(self.addrs, addr) - 1
        j = idx
        while j > 0:
            if self.insns[j].mnemonic == "ret":
                return self.insns[j + 1].address
            j -= 1
        return self.insns[0].address

    def analyze_calls(self, start: int, length: int) -> list[_Call]:
        tracker = _Tracker(self.raw)
        calls = []
        for insn in self.window(start, length):
            tracker.step(insn)
            for ev in tracker.events:
                if isinstance(ev, _Call):
                    calls.append(ev)
            tracker.events.clear()
        return calls

    def find_label_uses_all(self, labels) -> list[tuple[int, int]]:
        tracker = _Tracker(self.raw)
        hits = []
        for insn in self.insns:
            tracker.step(insn)
            for ev in tracker.events:
                if not isinstance(ev, _Call) and ev[0] == "const" \
                        and ev[3] in labels:
                    hits.append((ev[1], ev[3]))
            tracker.events.clear()
        return hits

    def find_label_uses(self, labels) -> tuple[int, int] | None:
        hits = self.find_label_uses_all(labels)
        return hits[0] if hits else None

    def analyze_features(self):
        hits = self.find_label_uses_all(KNOWN_FEATURE_LABELS)
        if not hits:
            raise ValueError("dispatcher feature label not found")
        # Keep the cluster around the first feature label.  Dispatchers are
        # emitted as a contiguous sequence of gate/label/crypto/handler blocks;
        # the surrounding entry function contains internal returns, so a
        # linear scan from a prologue is not reliable.
        first_addr, _label = hits[0]
        cluster = [item for item in hits if abs(item[0] - first_addr) < 0x2000]
        min_hit = min(addr for addr, _ in cluster)
        max_hit = max(addr for addr, _ in cluster)
        window_start = max(0, min_hit - 0x180)
        window = self.window(window_start, (max_hit - window_start) + 0x800)
        # The first call after the first feature label is the HKDF/PRF wrapper.
        crypto_fn = None
        for insn in window:
            if insn.address <= min_hit:
                continue
            if insn.mnemonic == "bl" and insn.ops \
                    and insn.ops[0].type == ARM64_OP_IMM:
                crypto_fn = insn.ops[0].imm
                break
        if crypto_fn is None:
            raise ValueError("core_crypto_hash call not found in dispatcher")
        # The pre-dispatch callback is the last direct call before the first
        # feature block's gate (if the dispatcher calls one).
        pre_mix = None
        for insn in self.window(max(0, min_hit - 0x200), 0x200):
            if insn.address >= min_hit:
                break
            if insn.mnemonic == "bl" and insn.ops \
                    and insn.ops[0].type == ARM64_OP_IMM:
                pre_mix = insn.ops[0].imm
        # Every feature block is gate -> mov/movk label -> bl crypto -> bl handler.
        features = self._parse_feature_blocks(window, crypto_fn, [])
        known = [f for f in features if f.label in KNOWN_FEATURE_LABELS]
        if known:
            features = known
        func_start = min((f.gate_addr for f in features), default=window_start)
        return {
            "func_start": window_start,
            "hit_addr": min_hit,
            "crypto_fn": crypto_fn,
            "pre_mix": pre_mix,
            "features": features,
        }

    def _parse_feature_blocks(self, window, crypto_fn, all_calls):
        # Walk the block telegraph: every feature block is
        #   gate (adrp/ldrb/tbz) -> mov/movk label -> bl crypto -> bl handler
        tracker = _Tracker(self.raw)
        bl_events: list[_Call] = []
        events: list[tuple] = []
        for insn in window:
            tracker.step(insn)
            for ev in tracker.events:
                if isinstance(ev, _Call):
                    bl_events.append(ev)
                    events.append(("call", len(bl_events) - 1, ev))
                elif ev[0] == "gate":
                    events.append(("gate", insn.address, ev[2], ev[3], ev[4]))
                elif ev[0] == "const" and ev[3] > 0xFFFFFFFF:
                    events.append(("const", insn.address, ev[3]))
            tracker.events.clear()

        features = []
        pending_gate = None
        pending_const = None
        pending_const_addr = 0
        for event in events:
            kind = event[0]
            if kind == "gate":
                pending_gate = event[2:5]  # (gate_addr, bit, is_tbz)
            elif kind == "const":
                if event[1] - pending_const_addr < 0x100 or pending_const is None:
                    pending_const = event[2]
                    pending_const_addr = event[1]
                else:
                    pending_const = event[2]
                    pending_const_addr = event[1]
            elif kind == "call":
                call = event[2]
                if call.target == crypto_fn:
                    if pending_gate and pending_const:
                        # Feature buffer pointer is the crypto call's x1.
                        buf_arg = call.args.get("x1")
                        handler = None
                        call_index = event[1]
                        for next_call in bl_events[call_index + 1:call_index + 8]:
                            if next_call.target is None:
                                continue
                            if buf_arg is not None and any(
                                next_call.args.get(r) == buf_arg
                                for r in ("x1", "x2", "x3")
                            ):
                                handler = next_call.target
                                break
                        if handler is None and call_index + 1 < len(bl_events):
                            handler = bl_events[call_index + 1].target
                        features.append(_Feature(
                            gate_addr=pending_gate[0],
                            gate_bit=pending_gate[1],
                            gate_is_tbz=pending_gate[2],
                            label=pending_const,
                            handler=handler,
                        ))
                    pending_gate = None
                    pending_const = None
        return features


@dataclass
class _Feature:
    gate_addr: int
    gate_bit: int
    gate_is_tbz: bool
    label: int
    handler: int | None


@dataclass
class _CoreInfo:
    entry_offset: int
    init_array: list[int]
    static32_off: int
    static64_off: int
    hmac_off: int
    sig_wrapper_off: int
    sig_check_off: int
    sig_mix_off: int
    schemes: tuple[int, ...]
    resource_wrapper_off: int
    resource_count_off: int
    core_stage_off: int
    keyed_hash_off: int
    fixed28_off: int
    core_salt_off: int
    dispatcher_start: int
    features: list[_Feature]
    pre_mix_off: int | None
    auxv_global_off: int | None
    message_off: int
    message_toggles: list[tuple[int, int]]
    key9_loader_off: int | None
    bundle_decrypt_off: int | None
    wt_off: int | None
    native_key_off: int | None
    native_key_size: int
    resource9_label: int | None
    resource9_loader_off: int | None
    string_handler_off: int | None
    # Compatibility/back-compat aliases used by older helpers.
    pre_mix_off_alias: int | None = None
    df34_off: int | None = None


def _init_array(core: native.InnerCore) -> list[int]:
    tags = core.tags
    if native.DT_INIT_ARRAY not in tags:
        return []
    off = tags[native.DT_INIT_ARRAY][0]
    size = tags.get(native.DT_INIT_ARRAYSZ, [0])[0]
    out = []
    for index in range(0, size, 8):
        if off + index + 8 > len(core.image):
            break
        value = struct.unpack_from("<Q", core.image, off + index)[0]
        if core.base <= value < core.base + len(core.raw):
            out.append(value - core.base)
        elif 0 < value < len(core.raw):
            out.append(value)
    return out


def _find_auxv_global(analyzer: _Analyzer) -> int | None:
    """Locate the getauxval implementation and its auxv pointer global."""
    insns = analyzer.insns
    for idx, insn in enumerate(insns):
        if insn.mnemonic != "ldr" or len(insn.ops) != 2 \
                or insn.ops[0].type != ARM64_OP_REG \
                or insn.ops[1].type != ARM64_OP_MEM:
            continue
        mem = insn.ops[1].mem
        if not mem.disp:
            continue
        base_name = insn.insn.reg_name(mem.base) if mem.base else ""
        dst_name = insn.insn.reg_name(insn.ops[0].reg)
        base_addr = None
        for back in range(idx - 1, max(-1, idx - 4), -1):
            prev = insns[back]
            if prev.mnemonic == "adrp" and len(prev.ops) == 2 \
                    and prev.ops[0].type == ARM64_OP_REG \
                    and prev.ops[1].type == ARM64_OP_IMM \
                    and prev.insn.reg_name(prev.ops[0].reg) == base_name:
                base_addr = prev.ops[1].imm + mem.disp
                break
        if base_addr is None or idx + 1 >= len(insns):
            continue
        nxt = insns[idx + 1]
        if nxt.mnemonic != "ldr" or len(nxt.ops) != 2 \
                or nxt.ops[1].type != ARM64_OP_MEM \
                or nxt.ops[1].mem.disp != 0 \
                or nxt.insn.reg_name(nxt.ops[1].mem.base) != dst_name:
            continue
        text = " ".join(f"{x.mnemonic} {x.op_str}" for x in insns[idx:idx + 18])
        if "add" in text and "#0x10" in text and "cmp" in text \
                and "ldur" in text and "#-8" in text:
            return base_addr
    return None


def _find_message_toggles(analyzer: _Analyzer, message_off: int) -> list[tuple[int, int]]:
    """Find byte offsets in the 64-byte message that clean paths XOR-toggle.

    The clean-device paths patch bytes of the static message before the top
    HMAC.  Each toggle is an ``adr <msg>; ... ldrb; eor; strb`` sequence, with
    the XOR constant either an immediate or a register loaded just before.
    """
    found: dict[int, int] = {}
    for idx, insn in enumerate(analyzer.insns):
        if insn.mnemonic != "strb" or len(insn.ops) < 2 \
                or insn.ops[1].type != ARM64_OP_MEM:
            continue
        mem = insn.ops[1].mem
        if not 0 <= mem.disp < 0x40:
            continue
        base_name = insn.insn.reg_name(mem.base) if mem.base else ""
        src_name = insn.insn.reg_name(insn.ops[0].reg)
        adr_index = None
        # The base register is set by an ADR of the message buffer earlier in
        # the same function.  Functions contain several returns, so use
        # the nearest matching ADR rather than stopping at the first ret.
        for back in range(idx - 1, max(-1, idx - 0x400), -1):
            prev = analyzer.insns[back]
            if prev.mnemonic == "adr" and len(prev.ops) == 2 \
                    and prev.ops[0].type == ARM64_OP_REG \
                    and prev.ops[1].type == ARM64_OP_IMM \
                    and prev.insn.reg_name(prev.ops[0].reg) == base_name \
                    and prev.ops[1].imm == message_off:
                adr_index = back
                break
        if adr_index is None:
            continue
        xor_value = None
        for back in range(idx - 1, max(adr_index, idx - 20), -1):
            prev = analyzer.insns[back]
            if prev.mnemonic == "eor" and len(prev.ops) == 3 \
                    and prev.insn.reg_name(prev.ops[0].reg) == src_name:
                if prev.ops[2].type == ARM64_OP_IMM:
                    xor_value = prev.ops[2].imm
                    break
                if prev.ops[2].type == ARM64_OP_REG:
                    other = prev.insn.reg_name(prev.ops[2].reg)
                    for q in range(back - 1, max(adr_index, back - 40), -1):
                        const = analyzer.insns[q]
                        if const.mnemonic in ("mov", "movz", "movn") \
                                and len(const.ops) == 2 \
                                and const.insn.reg_name(const.ops[0].reg) == other \
                                and const.ops[1].type == ARM64_OP_IMM:
                            if const.mnemonic == "movn":
                                xor_value = (~const.ops[1].imm) & 0xFF
                            else:
                                xor_value = const.ops[1].imm & 0xFF
                            break
                    if xor_value is not None:
                        break
        if xor_value is not None:
            found.setdefault(mem.disp, xor_value & 0xFF)
    return sorted(found.items())


def _find_resource_count_offset(analyzer: _Analyzer, wrapper_off: int,
                                entry_off: int) -> int | None:
    """Find the little-endian u32 byte loader that feeds the resource stage.

    The entry loads four bytes from a static address, ORs them into x1 and
    calls the resource wrapper.  We resolve the static address from the
    instructions immediately preceding the call.
    """
    calls = analyzer.analyze_calls(entry_off, 0x1800)
    call_addr = None
    for call in calls:
        if call.target == wrapper_off:
            call_addr = call.address
            break
    if call_addr is None:
        return None
    regs: dict[str, int] = {}
    loads: list[int] = []
    for insn in analyzer.window(max(0, call_addr - 0x100), 0x100):
        if insn.address > call_addr:
            break
        if insn.mnemonic == "adrp" and len(insn.ops) == 2 \
                and insn.ops[0].type == ARM64_OP_REG \
                and insn.ops[1].type == ARM64_OP_IMM:
            regs[insn.insn.reg_name(insn.ops[0].reg)] = insn.ops[1].imm
        elif insn.mnemonic == "add" and len(insn.ops) == 3 \
                and insn.ops[0].type == ARM64_OP_REG \
                and insn.ops[1].type == ARM64_OP_REG \
                and insn.ops[2].type == ARM64_OP_IMM:
            dst = insn.insn.reg_name(insn.ops[0].reg)
            src = insn.insn.reg_name(insn.ops[1].reg)
            if src in regs:
                regs[dst] = regs[src] + insn.ops[2].imm
        elif insn.mnemonic == "ldrb" and len(insn.ops) == 2 \
                and insn.ops[1].type == ARM64_OP_MEM:
            base = insn.insn.reg_name(insn.ops[1].mem.base)
            if base in regs:
                addr = regs[base] + insn.ops[1].mem.disp
                if addr not in loads:
                    loads.append(addr)
    if not loads:
        return None
    # Four consecutive byte loads from one address identify the counter.
    for addr in loads:
        if all(addr + index in loads for index in range(4)):
            return addr
    return loads[0]


def _find_scheme_worker(analyzer: _Analyzer, wrapper_off: int) -> tuple[int | None, list[int]]:
    worker = None
    schemes: list[int] = []
    for call in analyzer.analyze_calls(wrapper_off, 0x500):
        arg3 = call.args.get("x3")
        if arg3 and arg3[0] == "imm" and arg3[1] in (SCHEME_V2, SCHEME_V3):
            worker = call.target
            if arg3[1] not in schemes:
                schemes.append(arg3[1])
    return worker, schemes


def _find_core_stage(analyzer: _Analyzer, stage_off: int
                     ) -> tuple[int | None, int | None, int | None]:
    keyed = fixed28 = salt = None
    for call in analyzer.analyze_calls(stage_off, 0x300):
        args = call.args
        a1 = args.get("x1")
        a2 = args.get("x2")
        a4 = args.get("x4")
        if a1 and a1[0] == "addr" and a2 == ("imm", 0x28) and a4 == ("imm", 0x20):
            keyed = call.target
            fixed28 = a1[1]
        # The keyed-hash wrapper is called with the salt address as x1.
        if call.target and keyed and call.target == keyed:
            break
    if fixed28 is not None:
        # The salt record address appears as the 0x28-byte key argument to the
        # unwrap call in the same stage; locate it by the same pattern.
        for call in analyzer.analyze_calls(stage_off, 0x300):
            a1 = call.args.get("x1")
            if a1 and a1[0] == "addr" and a1[1] != fixed28:
                # Prefer an address that points to a 0x28-byte record and is
                # followed by a 0x20-byte output argument.
                if call.args.get("x2") == ("imm", 0x28) \
                        and call.args.get("x4") == ("imm", 0x20):
                    salt = a1[1]
    if salt is None:
        salt = fixed28
    return keyed, fixed28, salt


def _find_key9_and_wt(analyzer: _Analyzer, dispatcher: dict,
                      features: list[_Feature], keyed_hash: int | None
                      ) -> tuple[int | None, int | None, int | None, int | None,
                                int, int | None]:
    """Discover the key-9 helper loader, bundle decryptor, native wt() and
    resource-9 loader (when present) from the dispatcher/entry code."""
    pre_mix = dispatcher.get("pre_mix")
    key9_loader = None
    wt_off = None
    bundle_decrypt = None

    # Walk the pre-dispatch callback chain to find a function that references
    # a resource-9 style loader or registers a native method via JNI 0x6b8.
    if pre_mix:
        for call in analyzer.analyze_calls(pre_mix, 0x400):
            if call.target and call.target >= 0x1000:
                target = call.target
                if target == dispatcher.get("crypto_fn"):
                    continue
                # A key-9 loader registers the native wt() method (JNI 0x6b8)
                # and/or invokes a 0x30/0x28 keyed hash.
                body = analyzer.window(target, 0x600)
                disps = set()
                has_register = False
                for insn in body:
                    if insn.mnemonic in ("ldr", "ldrb", "ldrh") \
                            and len(insn.ops) >= 2 and insn.ops[1].type == ARM64_OP_MEM:
                        disps.add(insn.ops[1].mem.disp)
                    if insn.mnemonic == "ldr" and len(insn.ops) == 2 \
                            and insn.ops[1].type == ARM64_OP_MEM \
                            and insn.ops[1].mem.disp == 0x6B8:
                        has_register = True
                if 0x580 in disps and 0x680 in disps and has_register:
                    key9_loader = target
                    break
        if key9_loader is None:
            # C1/C2 dispatchers inline the key-9 loader in the entry function;
            # look for the JNI RegisterNatives pattern near the pre-dispatch
            # callback or the dispatcher window.
            for insn in analyzer.window(max(0, dispatcher["hit_addr"] - 0x8000),
                                       0x10000):
                if insn.mnemonic == "adr" and len(insn.ops) == 2 \
                        and insn.ops[0].type == ARM64_OP_REG \
                        and insn.ops[1].type == ARM64_OP_IMM:
                    target = insn.ops[1].imm
                    if 0x1000 <= target < analyzer.text_len:
                        # Candidate native method body: uses JNI NewByteArray
                        # and SetByteArrayRegion.
                        disps = set()
                        for sub in analyzer.window(target, 0x1C0):
                            if sub.mnemonic in ("ldr", "ldrb") \
                                    and len(sub.ops) >= 2 \
                                    and sub.ops[1].type == ARM64_OP_MEM:
                                disps.add(sub.ops[1].mem.disp)
                        if 0x580 in disps and 0x680 in disps:
                            wt_off = target
                            break
    # If pre_mix itself is the key-9 loader (B-like inline dispatch), inspect
    # its direct callees for the key-9 loader function.
    if pre_mix and key9_loader is None:
        for call in analyzer.analyze_calls(pre_mix, 0x300):
            if call.target and call.target >= 0x1000:
                body = analyzer.window(call.target, 0x500)
                if any(insn.mnemonic == "ldr" and len(insn.ops) == 2
                       and insn.ops[1].type == ARM64_OP_MEM
                       and insn.ops[1].mem.disp == 0x6B8 for insn in body):
                    key9_loader = call.target
                    break

    # Fallback: locate the key-9 class/method setter by its JNI field/static
    # method table accesses even when the pre-dispatch call chain does not
    # expose it directly.
    if key9_loader is None:
        for insn in analyzer.insns:
            if insn.mnemonic != "ldr" or len(insn.ops) < 2 \
                    or insn.ops[1].type != ARM64_OP_MEM \
                    or insn.ops[1].mem.disp != 0x6B8:
                continue
            idx = bisect.bisect_left(analyzer.addrs, insn.address)
            start = None
            for back in range(idx, max(-1, idx - 0x200), -1):
                cur = analyzer.insns[back]
                if cur.mnemonic == "stp" and "x29, x30" in cur.op_str:
                    start = cur.address
                    break
            if start is None:
                continue
            disps = set()
            for cur in analyzer.window(start, 0x600):
                if cur.mnemonic in ("ldr", "ldrb", "ldrh") \
                        and len(cur.ops) >= 2 \
                        and cur.ops[1].type == ARM64_OP_MEM:
                    disps.add(cur.ops[1].mem.disp)
            if {0x480, 0x488, 0x6B8} <= disps:
                key9_loader = start
                break

    # Native wt() implementation: find a function whose body allocates a JNI
    # byte array, fills it from a static constant and returns it.
    if wt_off is None:
        for insn in analyzer.insns:
            if insn.mnemonic != "adr" or len(insn.ops) != 2 \
                    or insn.ops[0].type != ARM64_OP_REG \
                    or insn.ops[1].type != ARM64_OP_IMM:
                continue
            target = insn.ops[1].imm
            if not (0x1000 <= target < len(analyzer.raw)):
                continue
            # Native data target must be outside the text or in RW data and the
            # surrounding function must use both JNI byte-array calls.
            lo = max(0, bisect.bisect_left(analyzer.addrs, insn.address) - 0x80)
            hi = min(len(analyzer.insns),
                     bisect.bisect_left(analyzer.addrs, insn.address) + 0x80)
            disps = set()
            for sub in analyzer.insns[lo:hi]:
                if sub.mnemonic in ("ldr", "ldrb") and len(sub.ops) >= 2 \
                        and sub.ops[1].type == ARM64_OP_MEM:
                    disps.add(sub.ops[1].mem.disp)
            if 0x580 in disps and 0x680 in disps:
                # Locate the containing function by walking backwards to a
                # prologue (sub sp / stp x29,x30) or a ret boundary.
                idx = bisect.bisect_left(analyzer.addrs, insn.address)
                start = insn.address
                for back in range(idx, max(-1, idx - 0x100), -1):
                    cur = analyzer.insns[back]
                    if cur.mnemonic in ("ret",) and cur.address < insn.address:
                        start = analyzer.insns[back + 1].address
                        break
                    if cur.mnemonic == "sub" and cur.op_str.startswith("sp, sp,"):
                        start = cur.address
                        break
                wt_off = start
                break

    # Bundle decryptor: a function called from a feature handler that invokes
    # the keyed-hash wrapper with a 0x30-byte key and 0x28-byte output.
    if keyed_hash is not None:
        for feature in features:
            if not feature.handler:
                continue
            for call in analyzer.analyze_calls(feature.handler, 0x500):
                target = call.target
                if target is None or target < 0x1000:
                    continue
                inner = analyzer.analyze_calls(target, 0x240)
                if any(sc.target == keyed_hash
                       and sc.args.get("x2") == ("imm", 0x30)
                       and sc.args.get("x4") == ("imm", 0x28)
                       for sc in inner):
                    bundle_decrypt = target
                    break
            if bundle_decrypt is not None:
                break

    # Resource-9 loader: code containing the 0x3045... label or calling the
    # keyed resource decryptor with a 0x2c output.  Discover by scanning for
    # the resource-9 label constant or by the 0x800e4/0x5cf34 wrapper call
    # preceded by an 8-byte immediate stored on the stack.
    resource9_label = None
    resource9_loader = None
    for insn in analyzer.insns:
        if insn.mnemonic in ("mov", "movz", "movk"):
            pass
    # Use the constant tracker over all instructions to locate the label.
    tracker = _Tracker(analyzer.raw)
    for insn in analyzer.insns:
        tracker.step(insn)
        for ev in tracker.events:
            if not isinstance(ev, _Call) and ev[0] == "const" \
                    and ev[3] == RESOURCE9_LABEL:
                resource9_label = RESOURCE9_LABEL
                # Find the containing function start.
                idx = bisect.bisect_left(analyzer.addrs, ev[1])
                for back in range(idx, max(-1, idx - 0x200), -1):
                    cur = analyzer.insns[back]
                    if cur.mnemonic == "sub" and cur.op_str.startswith("sp, sp,"):
                        resource9_loader = cur.address
                        break
                break
        tracker.events.clear()
        if resource9_loader is not None:
            break

    return key9_loader, bundle_decrypt, wt_off, resource9_loader, \
        RESOURCE9_LABEL if resource9_loader is not None else None, None


def _analyze_core(core: native.InnerCore, analyzer: _Analyzer) -> _CoreInfo:
    entry = core.entry_offset
    if not 0 < entry < analyzer.text_len:
        raise ValueError(f"bad inner entry offset {entry:#x}")
    calls = analyzer.analyze_calls(entry, 0x1800)
    top = None
    top_index = -1
    for index, call in enumerate(calls):
        args = call.args
        a0 = args.get("x0")
        a1 = args.get("x1")
        a2 = args.get("x2")
        a3 = args.get("x3")
        if (a0 and a0[0] == "addr" and a1 and a1 == ("imm", 0x20)
                and a2 and a2[0] == "addr" and a3 and a3 == ("imm", 0x40)):
            top = call
            top_index = index
            break
    if top is None:
        raise ValueError("top-PRK HMAC call not found in inner entry")
    static32_off = top.args["x0"][1]
    static64_off = top.args["x2"][1]
    message_off = static64_off
    hmac_off = top.target
    top_buf = top.args.get("x4")

    following = [call for call in calls[top_index + 1:]
                 if call.target and call.target >= 0x1000]
    sig_wrapper = sig_mix = None
    schemes: list[int] = []
    for call in following[:10]:
        worker, worker_schemes = _find_scheme_worker(analyzer, call.target)
        if worker is not None:
            sig_wrapper = call.target
            sig_mix = worker
            schemes = worker_schemes
            break
    if sig_mix is None:
        raise ValueError("signature-mixing function not found")

    resource_wrapper = None
    if top_buf is not None:
        for call in following[:14]:
            if call.args.get("x0") == top_buf:
                if call.target != sig_wrapper:
                    resource_wrapper = call.target
                    break
    if resource_wrapper is None:
        raise ValueError("resource stage call not found")
    resource_count_off = _find_resource_count_offset(
        analyzer, resource_wrapper, entry
    )

    core_stage = None
    if top_buf is not None:
        for call in following[:16]:
            if call.args.get("x0") == top_buf and call.target not in (
                    sig_wrapper, resource_wrapper):
                core_stage = call.target
                break
    if core_stage is None:
        raise ValueError("core self-hash stage call not found")
    keyed_hash, fixed28, salt = _find_core_stage(analyzer, core_stage)
    if keyed_hash is None or fixed28 is None:
        raise ValueError("core self-hash stage pattern not found")

    dispatcher = analyzer.analyze_features()
    features: list[_Feature] = dispatcher["features"]
    if not features:
        raise ValueError("no dispatcher features recovered")

    key9_loader, bundle_decrypt, wt_off, resource9_loader, resource9_label, _ = \
        _find_key9_and_wt(analyzer, dispatcher, features, keyed_hash)

    # Native data constant (used by native string decryptor / key9 DEX).
    native_key_off = None
    native_key_size = 0x20
    if wt_off is not None:
        for insn in analyzer.window(wt_off, 0x300):
            if insn.mnemonic == "adr" and len(insn.ops) == 2 \
                    and insn.ops[0].type == ARM64_OP_REG \
                    and insn.ops[1].type == ARM64_OP_IMM:
                target = insn.ops[1].imm
                if 0x1000 <= target < len(analyzer.raw):
                    native_key_off = target
                    break

    auxv_global = _find_auxv_global(analyzer)
    toggles = _find_message_toggles(analyzer, message_off)

    # String handler: the feature whose handler configures the native string
    # decoder (L3 handler, or a handler that decodes an AEAD table).
    string_handler = None
    for feature in features:
        if feature.label == L3_LABEL and feature.handler:
            string_handler = feature.handler
            break

    return _CoreInfo(
        entry_offset=entry,
        init_array=_init_array(core),
        static32_off=static32_off,
        static64_off=static64_off,
        hmac_off=hmac_off,
        sig_wrapper_off=sig_wrapper,
        sig_check_off=sig_wrapper,
        sig_mix_off=sig_mix,
        schemes=tuple(schemes),
        resource_wrapper_off=resource_wrapper,
        resource_count_off=resource_count_off,
        core_stage_off=core_stage,
        keyed_hash_off=keyed_hash,
        fixed28_off=fixed28,
        core_salt_off=salt,
        dispatcher_start=dispatcher["func_start"],
        features=features,
        pre_mix_off=dispatcher.get("pre_mix"),
        auxv_global_off=auxv_global,
        message_off=message_off,
        message_toggles=toggles,
        key9_loader_off=key9_loader,
        bundle_decrypt_off=bundle_decrypt,
        wt_off=wt_off,
        native_key_off=native_key_off,
        native_key_size=native_key_size,
        resource9_label=resource9_label,
        resource9_loader_off=resource9_loader,
        string_handler_off=string_handler,
        pre_mix_off_alias=dispatcher.get("pre_mix"),
        df34_off=key9_loader,
    )


def _find_wt_function(analyzer: _Analyzer, df34_off: int) -> int | None:
    for insn in analyzer.window(df34_off, 0x350):
        if insn.mnemonic == "adr" and len(insn.ops) == 2 \
                and insn.ops[0].type == ARM64_OP_REG \
                and insn.ops[1].type == ARM64_OP_IMM:
            target = insn.ops[1].imm
            if not (0x1000 <= target < analyzer.text_len):
                continue
            disps = set()
            for sub in analyzer.window(target, 0x1C0):
                if sub.mnemonic in ("ldr", "ldrb") and len(sub.ops) >= 2 \
                        and sub.ops[1].type == ARM64_OP_MEM:
                    disps.add(sub.ops[1].mem.disp)
            if 0x580 in disps and 0x680 in disps:
                return target
    return None


# ---------------------------------------------------------------------------
# String decryptor object


def _ror32(value: int, count: int) -> int:
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF


def _compensation_chain(value: int) -> int:
    return (_ror32(value, 17) ^ _ror32(value, 19) ^ (value >> 10)) & 0xFFFFFFFF


def _parse_table_offsets(blob: bytes) -> tuple[int, list[int]]:
    if len(blob) < 0x84:
        raise ValueError("table blob too small")
    count = struct.unpack_from("<I", blob, 0x80)[0]
    if not 1 <= count <= 1_000_000:
        raise ValueError("bad table count")
    base = 0x84
    pos = 0
    offsets = []
    for _ in range(count):
        offsets.append(pos)
        p = base + pos
        val = 0
        shift = 0
        while True:
            if p >= len(blob):
                raise ValueError("truncated ULEB in table")
            b = blob[p]
            p += 1
            val |= (b & 0x7F) << shift
            if not b & 0x80:
                break
            shift += 7
            if shift > 35:
                raise ValueError("bad ULEB in table")
        pos = (p - base) + val
        if base + pos > len(blob):
            raise ValueError("table entry out of range")
    if base + pos != len(blob):
        if any(blob[base + pos:]):
            raise ValueError("table has trailing data")
    return count, offsets


class NativeStringDecryptor:
    """Offline emulation of the core's ``s()`` string decoder."""

    def __init__(self, core: native.InnerCore, s_core_off: int,
                 table_blob: bytes, these_offsets: int, offsets: list[int],
                 key_nonce: bytes, handler_off: int, analyzer: _Analyzer):
        self.core = core
        self.s_core_off = s_core_off
        self.table_blob = table_blob
        self.count = struct.unpack_from("<I", table_blob, 0x80)[0]
        self.cache: dict[tuple[int, str], str | None] = {}

        # Discover key-block init / globals from the string handler.
        handler_calls = analyzer.analyze_calls(handler_off, 0x500)
        kb_call = None
        for call in handler_calls:
            a2 = call.args.get("x2")
            if a2 and a2[0] == "imm" and a2[1] in (0x80, 0x100, 0xC0):
                kb_call = call
                break
        if kb_call is None or kb_call.target is None:
            raise ValueError("string key-block initializer not found")
        kb_bits = kb_call.args["x2"][1]

        # s() core function: an ADR target in the handler whose body reads
        # CallStaticObjectMethod + CallObjectMethod + CallIntMethod +
        # NewStringUTF + ExceptionCheck.
        s_core_off = None
        needed = {0x390, 0x110, 0x188, 0x538, 0x720}
        for insn in analyzer.window(handler_off, 0x500):
            if insn.mnemonic != "adr" or len(insn.ops) != 2 \
                    or insn.ops[1].type != ARM64_OP_IMM:
                continue
            target = insn.ops[1].imm
            if not 0x1000 <= target < analyzer.text_len:
                continue
            disps = set()
            for sub in analyzer.window(target, 0x320):
                if sub.mnemonic in ("ldr", "ldrb", "ldrh") \
                        and len(sub.ops) >= 2 and sub.ops[1].type == ARM64_OP_MEM:
                    disps.add(sub.ops[1].mem.disp)
            if needed <= disps:
                s_core_off = target
                break
        if s_core_off is None:
            raise ValueError("s() string decoder not found")
        self.s_core_off = s_core_off

        # Global block base from the ldrh [base, #0x44] sequence.
        adr_regs: dict[str, int] = {}
        globals_off = None
        for insn in analyzer.window(s_core_off, 0x340):
            if insn.mnemonic == "adr" and len(insn.ops) == 2 \
                    and insn.ops[0].type == ARM64_OP_REG \
                    and insn.ops[1].type == ARM64_OP_IMM:
                name = insn.insn.reg_name(insn.ops[0].reg)
                adr_regs["x" + name[1:]] = insn.ops[1].imm
            elif insn.mnemonic == "ldrh" and len(insn.ops) >= 2 \
                    and insn.ops[1].type == ARM64_OP_MEM \
                    and insn.ops[1].mem.disp == 0x44:
                bname = insn.insn.reg_name(insn.ops[1].mem.base)
                bcanon = "x" + bname[1:]
                if bcanon in adr_regs:
                    globals_off = adr_regs[bcanon]
                    break
        if globals_off is None:
            raise ValueError("string global block not found")
        self.globals_off = globals_off

        # Build the runtime key block and table/offset buffers.
        keyblock = core.alloc(0x120, zero=True)
        inp_len = max(0x40, ((kb_bits + 7) // 8) + 0x10)
        inp = core.alloc(inp_len, zero=True)
        tail = key_nonce[0x2C:]
        core.write(inp, tail[:inp_len])
        ret = core.call(kb_call.target, [keyblock, inp, kb_bits], count=100_000_000)
        if ret not in (0,):
            pass
        salt = (keyblock & 0xFFFFFFFF) ^ ((core.base + s_core_off) & 0xFFFFFFFF)
        chain = _compensation_chain(salt)
        words = list(struct.unpack("<4I", core.read(keyblock + 0x10, 16)))
        for i in range(4):
            words[i] ^= chain
            chain = _compensation_chain(chain)
        core.write(keyblock + 0x10, struct.pack("<4I", *words))

        table_addr = core.alloc(len(table_blob))
        core.write(table_addr, table_blob)
        offsets_addr = core.alloc(4 * len(offsets))
        core.write(offsets_addr,
                   struct.pack("<%dI" % len(offsets), *offsets))
        G = core.base + globals_off
        core.write(G + 0x00, struct.pack("<Q", keyblock))
        core.write(G + 0x08, struct.pack("<Q", table_addr + 0x84))
        core.write(G + 0x10, struct.pack("<Q", self.count))
        core.write(G + 0x18, struct.pack("<Q", offsets_addr))
        core.write(G + 0x20, struct.pack("<Q", 0x1111))
        core.write(G + 0x28, struct.pack("<Q", 0x2222))
        core.write(G + 0x30, struct.pack("<Q", 0x3333))
        core.write(G + 0x38, struct.pack("<Q", 0x4444))
        extra32 = struct.unpack_from("<I", key_nonce, 0x3C)[0]
        extra16 = struct.unpack_from("<H", key_nonce, 0x40)[0]
        core.write(G + 0x40, struct.pack("<I", extra32))
        core.write(G + 0x44, struct.pack("<H", extra16))

    def decrypt(self, index: int, class_name: str) -> str | None:
        key = (index, class_name)
        if key in self.cache:
            return self.cache[key]
        core = self.core
        core.current_hash = strings.java_hash(class_name) & 0xFFFFFFFF
        core.captured_strings.clear()
        try:
            core.call(self.s_core_off, [core.env, 0, index], count=2_000_000)
        except Exception:
            self.cache[key] = None
            return None
        if not core.captured_strings:
            self.cache[key] = None
            return None
        raw = core.captured_strings[-1]
        value = strings.decode_literal(raw)
        self.cache[key] = value
        return value


class C1StringDecryptor:
    """Native C1/C2 string decoder (handler-driven, no fixed offsets)."""

    def __init__(self, core: native.InnerCore, analyzer: _Analyzer,
                 handler_off: int, table_blob: bytes, offsets: list[int],
                 string_header: bytes):
        self.core = core
        self.table_blob = table_blob
        self.count = struct.unpack_from("<I", table_blob, 0x80)[0]
        self.cache: dict[tuple[int, str], str | None] = {}

        handler_calls = analyzer.analyze_calls(handler_off, 0x500)
        kb_call = None
        for call in handler_calls:
            a2 = call.args.get("x2")
            if a2 and a2[0] == "imm" and a2[1] in (0x80, 0x100, 0xC0):
                kb_call = call
                break
        if kb_call is None or kb_call.target is None:
            raise ValueError("C1 string key-block initializer not found")
        kb_bits = kb_call.args["x2"][1]

        # Discover s() core via the handler's ADR target that reads the
        # standard JNI method table offsets.
        needed = {0x390, 0x110, 0x188, 0x538, 0x720}
        s_core_off = None
        for insn in analyzer.window(handler_off, 0x500):
            if insn.mnemonic != "adr" or len(insn.ops) != 2 \
                    or insn.ops[1].type != ARM64_OP_IMM:
                continue
            target = insn.ops[1].imm
            if not 0x1000 <= target < analyzer.text_len:
                continue
            disps = set()
            for sub in analyzer.window(target, 0x360):
                if sub.mnemonic in ("ldr", "ldrb", "ldrh") \
                        and len(sub.ops) >= 2 and sub.ops[1].type == ARM64_OP_MEM:
                    disps.add(sub.ops[1].mem.disp)
            if needed <= disps:
                s_core_off = target
                break
        if s_core_off is None:
            raise ValueError("C1 s() core not found")
        self.s_core_off = s_core_off

        # Discover the global pointer block written by the handler and read by
        # s(): locate the handler's ADR to a page that is also loaded in s().
        # The globals block holds: A(u32), B(u16), keyblock(u64), table_base,
        # count, offsets, payload, payload_len.
        globals_off = None
        # The handler initializes the global table/offset/count pointers with
        # an ADRP/ADD pair followed by stores at offsets 0, 0x10 and 0x20.
        h_insns = analyzer.window(handler_off, 0x500)
        for idx, insn in enumerate(h_insns):
            if insn.mnemonic != "adrp" or len(insn.ops) != 2 \
                    or insn.ops[0].type != ARM64_OP_REG \
                    or insn.ops[1].type != ARM64_OP_IMM:
                continue
            page = insn.ops[1].imm
            reg = insn.insn.reg_name(insn.ops[0].reg)
            add_off = None
            for nxt in h_insns[idx + 1:idx + 6]:
                if nxt.mnemonic == "add" and len(nxt.ops) == 3 \
                        and nxt.ops[0].type == ARM64_OP_REG \
                        and nxt.ops[1].type == ARM64_OP_REG \
                        and nxt.ops[2].type == ARM64_OP_IMM \
                        and nxt.insn.reg_name(nxt.ops[0].reg) == reg \
                        and nxt.insn.reg_name(nxt.ops[1].reg) == reg:
                    add_off = nxt.ops[2].imm
                    break
            if add_off is None:
                continue
            disps = set()
            for use in h_insns[idx + 1:]:
                if use.mnemonic in ("stp", "str"):
                    mem = next((op for op in use.ops
                                if op.type == ARM64_OP_MEM), None)
                    if mem is not None \
                            and use.insn.reg_name(mem.mem.base) == reg:
                        disps.add(mem.mem.disp)
            if {0, 0x10, 0x20} <= disps:
                globals_off = page + add_off
                break
        if globals_off is None:
            raise ValueError("C1 string global block not found")
        self.globals_off = globals_off
        # Handler base (A/B/key-block) is discovered from the handler's
        # address computations and stores: A at +0, B at +4, and a 64-bit
        # key-block pointer at a build-specific positive displacement (+8 or
        # +0xc in observed builds).
        ab_base = None
        keyblock_disp = 8
        reg_addrs: dict[str, int] = {}
        candidate_stores: dict[int, list[tuple[int, str]]] = {}
        for insn in analyzer.window(handler_off, 0x500):
            ops = insn.ops
            if insn.mnemonic in ("adr", "adrp") and len(ops) == 2 \
                    and ops[0].type == ARM64_OP_REG \
                    and ops[1].type == ARM64_OP_IMM:
                reg = insn.insn.reg_name(ops[0].reg)
                canon, _ = _normalize_reg(reg)
                if canon:
                    reg_addrs[canon] = ops[1].imm
            elif insn.mnemonic == "add" and len(ops) == 3 \
                    and ops[0].type == ARM64_OP_REG \
                    and ops[1].type == ARM64_OP_REG \
                    and ops[2].type == ARM64_OP_IMM:
                dst = _normalize_reg(insn.insn.reg_name(ops[0].reg))[0]
                src = _normalize_reg(insn.insn.reg_name(ops[1].reg))[0]
                if dst and src in reg_addrs:
                    reg_addrs[dst] = reg_addrs[src] + ops[2].imm
            elif insn.mnemonic == "mov" and len(ops) == 2 \
                    and ops[0].type == ARM64_OP_REG \
                    and ops[1].type == ARM64_OP_REG:
                dst = _normalize_reg(insn.insn.reg_name(ops[0].reg))[0]
                src = _normalize_reg(insn.insn.reg_name(ops[1].reg))[0]
                if dst and src in reg_addrs:
                    reg_addrs[dst] = reg_addrs[src]
            elif insn.mnemonic in ("str", "strh", "strb", "stur", "sturb",
                                   "sturh", "stp"):
                mem = next((op for op in ops if op.type == ARM64_OP_MEM), None)
                if mem is None or not mem.mem.base:
                    continue
                base = _normalize_reg(insn.insn.reg_name(mem.mem.base))[0]
                if base not in reg_addrs:
                    continue
                addr = reg_addrs[base]
                candidate_stores.setdefault(addr, []).append(
                    (mem.mem.disp, insn.op_str)
                )
        for addr, stores in candidate_stores.items():
            disps = {disp for disp, _op in stores}
            if not ({0, 4} <= disps):
                continue
            qword_disps = [
                disp for disp, op in stores
                if disp >= 8 and any(
                    token.startswith("x")
                    and not token.startswith("xzr")
                    and not token.startswith("x29")
                    and not token.startswith("x30")
                    for token in op.replace("[", " ").replace("]", " ")
                    .replace(",", " ").split()
                )
            ]
            if qword_disps:
                ab_base = addr
                keyblock_disp = min(qword_disps)
                break
        if ab_base is None:
            ab_base = globals_off
        self.ab_base = ab_base
        self.keyblock_disp = keyblock_disp

        # Build the runtime key block exactly like the handler.
        keyblock = core.alloc(0x120, zero=True)
        inp_len = max(0x80, ((kb_bits + 7) // 8) + 0x10)
        inp = core.alloc(inp_len, zero=True)
        tail = string_header[0x2C:]
        core.write(inp, tail[:inp_len])
        core.call(kb_call.target, [keyblock, inp, kb_bits], count=100_000_000)
        salt = (keyblock & 0xFFFFFFFF) ^ ((core.base + s_core_off) & 0xFFFFFFFF)
        chain = _compensation_chain(salt)
        words = list(struct.unpack("<4I", core.read(keyblock + 0x10, 16)))
        for i in range(4):
            words[i] ^= chain
            chain = _compensation_chain(chain)
        core.write(keyblock + 0x10, struct.pack("<4I", *words))

        table_addr = core.alloc(len(table_blob))
        core.write(table_addr, table_blob)
        offsets_addr = core.alloc(4 * len(offsets))
        core.write(offsets_addr, struct.pack("<%dI" % len(offsets), *offsets))
        A = struct.unpack_from("<I", string_header, 0x3C)[0]
        B = struct.unpack_from("<H", string_header, 0x40)[0]
        G = core.base + ab_base
        core.write(G + 0x00, struct.pack("<I", A))
        core.write(G + 0x04, struct.pack("<H", B))
        core.write(G + self.keyblock_disp, struct.pack("<Q", keyblock))
        G2 = core.base + globals_off
        core.write(G2 + 0x00, struct.pack("<Q", table_addr + 0x84))
        core.write(G2 + 0x08, struct.pack("<Q", self.count))
        core.write(G2 + 0x10, struct.pack("<Q", offsets_addr))
        core.write(G2 + 0x18, struct.pack("<Q", table_addr))
        core.write(G2 + 0x20, struct.pack("<Q", len(table_blob)))

    def decrypt(self, index: int, class_name: str) -> str | None:
        key = (index, class_name)
        if key in self.cache:
            return self.cache[key]
        core = self.core
        core.current_hash = strings.java_hash(class_name) & 0xFFFFFFFF
        core.captured_strings.clear()
        try:
            core.call(self.s_core_off, [core.env, 0, index], count=2_000_000)
        except Exception:
            self.cache[key] = None
            return None
        if not core.captured_strings:
            self.cache[key] = None
            return None
        raw = core.captured_strings[-1]
        value = strings.decode_literal(raw)
        self.cache[key] = value
        return value


@dataclass
class NativeDerivation:
    header: bytes
    decryptor: NativeStringDecryptor | None
    asset_sha256: str | None = None
    info: dict = field(default_factory=dict)
    table_header: bytes | None = None
    string_header: bytes | None = None
    kind: str = "native"
    classic_key: bytes | None = None
    classic_a: int | None = None
    classic_b: int | None = None


# ---------------------------------------------------------------------------
# AKP helpers


def _apk_signing_pairs(path: str) -> tuple[bytes, set[int]] | None:
    try:
        size = os.path.getsize(path)
        window = min(size, 65536 + 22)
        with open(path, "rb") as fh:
            fh.seek(size - window)
            tail = fh.read(window)
        eocd = tail.rfind(b"PK\x05\x06")
        if eocd < 0:
            return None
        cd_off = struct.unpack_from("<I", tail, eocd + 16)[0]
        with open(path, "rb") as fh:
            fh.seek(cd_off - 24)
            head = fh.read(24)
            if len(head) < 24 or head[8:24] != b"APK Sig Block 42":
                return None
            block_size = struct.unpack_from("<Q", head, 0)[0]
            if block_size < 24 or block_size > 1 << 24:
                return None
            fh.seek(cd_off - block_size - 8)
            block = fh.read(block_size + 8)
    except (OSError, struct.error):
        return None
    if len(block) != block_size + 8 or block[-16:] != b"APK Sig Block 42":
        return None
    pairs = block[8:-24]
    ids: set[int] = set()
    pos = 0
    while pos + 12 <= len(pairs):
        length = struct.unpack_from("<Q", pairs, pos)[0]
        if length < 4 or pos + 8 + length > len(pairs):
            break
        ids.add(struct.unpack_from("<I", pairs, pos + 8)[0])
        pos += 8 + length
    return pairs, ids


def _public_dex_names(zf: zipfile.ZipFile) -> list[str]:
    names = []
    for name in zf.namelist():
        if "/" in name or not name.endswith(".dex"):
            continue
        stem = name[:-4]
        if stem == "classes":
            number = 1
        elif stem.startswith("classes") and stem[7:].isdigit():
            number = int(stem[7:])
        else:
            continue
        names.append((number, name))
    names.sort()
    return [name for _, name in names]


def _public_dex_entries(path: str) -> list[tuple[str, bytes]]:
    try:
        with zipfile.ZipFile(path) as zf:
            return [(name, zf.read(name)) for name in _public_dex_names(zf)]
    except (OSError, zipfile.BadZipFile, KeyError):
        return []


# ---------------------------------------------------------------------------
# Derivation pipeline


def _cache_key(apk_path: str, blobs: dict[str, bytes], base_apk: str | None,
               paths: list[str] | None) -> tuple:
    context = base_apk or apk_path
    blob_sig = tuple(sorted(
        (name, len(data), hashlib.sha256(data[:4096]).hexdigest())
        for name, data in blobs.items()
    ))
    return ("native", os.path.abspath(context),
            tuple(os.path.abspath(p) for p in (paths or [context])), blob_sig)


def _header_validates(blob: bytes, header: bytes) -> bool:
    for offset in container.find_frames(blob, header):
        try:
            plain = container.decrypt_frame(blob, header, offset, max_ct=32 << 20)
        except Exception:
            continue
        if dex.find(plain):
            return True
    return False


def derive_native(apk_path: str, blobs: dict[str, bytes],
                  base_apk: str | None = None,
                  paths: list[str] | None = None) -> NativeDerivation | None:
    context = base_apk or apk_path
    paths = list(paths or [context])
    if context not in paths:
        paths.insert(0, context)
    key = _cache_key(apk_path, blobs, base_apk, paths)
    cached = _NATIVE_CACHE.get(key)
    if isinstance(cached, Exception):
        raise cached
    if isinstance(cached, NativeDerivation):
        return cached
    try:
        result = _derive_native_uncached(apk_path, blobs, context, paths)
    except Exception as exc:
        # Cache errors as ValueError so repeated calls (header + strings) don't
        # repeat expensive emulation.
        wrapped = exc if isinstance(exc, ValueError) else ValueError(str(exc))
        _NATIVE_CACHE[key] = wrapped
        raise wrapped from exc
    _NATIVE_CACHE[key] = result
    return result


def _prf_blocks(seed: bytes, label: int | None, size: int) -> bytes:
    label_le = b"" if label is None else struct.pack("<Q", label)
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < size:
        if counter == 1:
            block = hmac.new(seed, label_le + b"\x01", hashlib.sha256).digest()
        else:
            block = hmac.new(seed, prev + label_le + bytes([counter]),
                              hashlib.sha256).digest()
        out += block
        prev = block
        counter += 1
        if counter > 255:
            raise ValueError("PRF output too long")
    return bytes(out[:size])


def _dp_decrypt(key: bytes, data: bytes) -> bytes:
    if len(key) != 32 or len(data) < 0x18 or len(data) % 8:
        raise ValueError("bad dp block")
    chaining = data[:8]
    out = bytearray(data[8:])
    ptr = len(out) - 8
    rounds = (len(data) // 8 - 1) * 6
    aes = AES.new(key, AES.MODE_ECB)
    for counter in range(rounds, 0, -1):
        mixed = bytes(a ^ b for a, b in zip(chaining,
                                            struct.pack(">Q", counter)))
        block = aes.decrypt(mixed + bytes(out[ptr:ptr + 8]))
        chaining = block[:8]
        out[ptr:ptr + 8] = block[8:16]
        ptr -= 8
        if ptr < 0:
            ptr = len(out) - 8
    return bytes(out)


def _setup_auxv(core: native.InnerCore, auxv_global_off: int | None) -> None:
    if auxv_global_off is None:
        return
    aux = core.alloc(0x40, zero=True)
    core.write(aux, struct.pack("<QQQQQQ", 0x10, 0, 6, 0x1000, 0, 0))
    core.write(core.base + auxv_global_off, struct.pack("<Q", aux))


def _run_init_array(core: native.InnerCore, init_array: list[int]) -> None:
    for fn in init_array:
        if not 0 < fn < len(core.raw):
            continue
        try:
            core.call(fn, [], count=50_000_000)
        except Exception:
            # Constructors execute environment probes; later stages do not
            # depend on a constructor that returns early or raises here.
            continue


def _derive_classic(apk_path: str, blobs: dict[str, bytes], context: str,
                    paths: list[str], core: native.InnerCore,
                    analyzer: _Analyzer, info: _CoreInfo,
                    prk: bytes) -> NativeDerivation | None:
    """Generic derivation for the classic (se.dat / DP key-block) family.

    Only the container header and string key depend on the seed chain; the
    remaining classic table parsing is handled by the legacy string decoder.
    """
    # The seed ladder uses PRF L1/L2/L3 and a classic AES key blob.
    l1 = _prf_blocks(prk, L1_LABEL, 64)
    l2 = _prf_blocks(l1[:32], L2_LABEL, 64)
    l3 = _prf_blocks(l2[:32], L3_LABEL, 64)
    # Try every blob that contains a candidate container frame.
    for blob in blobs.values():
        if len(blob) < 0x60:
            continue
        try:
            stream_key = hmac.new(l1[32:64], b"\x01", hashlib.sha256).digest()
            key_block = _dp_decrypt(stream_key, blob[:0x30])
        except Exception:
            continue
        candidate = key_block[:32] + blob[0x30:0x3C]
        if not _header_validates(blob, candidate):
            continue
        block1 = hmac.new(l3[32:64], b"\x01", hashlib.sha256).digest()
        block2 = hmac.new(l3[32:64], b"\x02", hashlib.sha256).digest()
        blob_key = block1 + block2[:6]
        return NativeDerivation(
            header=candidate,
            decryptor=None,
            asset_sha256=hashlib.sha256(blob).hexdigest(),
            table_header=None,
            string_header=None,
            kind="classic",
            classic_key=blob_key[:16],
            classic_a=int.from_bytes(blob_key[16:20], "little"),
            classic_b=int.from_bytes(blob_key[20:22], "little"),
            info={
                "entry": core.entry_offset,
                "final_prk": prk.hex(),
                "l1": l1.hex(),
                "l3": l3.hex(),
                "classic": True,
            },
        )
    return None


def _derive_aead_from_seed(core: native.InnerCore, analyzer: _Analyzer,
                           info: _CoreInfo, pre_seed: bytes,
                           entries_map: dict[int, bytes], asset_blob: bytes,
                           paths: list[str]
                           ) -> tuple[bytes, bytes, bytes, C1StringDecryptor | None, dict]:
    """Derive L1/L2/L3, the container header and table/string headers for
    C1/C2-style builds from the post-self-hash seed."""
    # Resource-9 bootstrap DEX -> native constant -> Dalvik mixer -> loader key.
    loader_key = None
    resource9_meta = {}
    if 9 in entries_map and info.resource9_label is not None:
        try:
            e9 = entries_map[9]
            hdr9 = _prf_blocks(pre_seed, info.resource9_label, 44)
            cipher = ChaCha20_Poly1305.new(key=hdr9[:32], nonce=hdr9[32:44])
            bootstrap = cipher.decrypt_and_verify(e9[:-16], e9[-16:])
            key9_dex = dalvik.DexFile(bootstrap)
            # Find the native constant via the core's native handler (or the
            # static data offset discovered from it).
            native_data = None
            if info.native_key_off is not None:
                native_data = core.read(core.base + info.native_key_off,
                                        info.native_key_size or 32)
            elif info.wt_off is not None:
                wt_ret = core.call(info.wt_off, [core.env, 0], count=20_000_000)
                arr = core.jni_arrays.get(wt_ret)
                if arr:
                    native_data = bytes(arr[:32])
            if native_data is None or len(native_data) < 32:
                raise ValueError("native bootstrap constant not found")
            native_data = native_data[:32]
            # Run the key-9 mixer with the public [B->[B helper.
            mixer = None
            for cls in key9_dex.classes.values():
                for method in cls.methods:
                    if method.code is None or method.ref.name in ("<init>", "<clinit>"):
                        continue
                    if method.access_flags & 0x0008 and method.ref.proto.params \
                            and method.ref.proto.params[0] in ("[I", "[B"):
                        mixer = method
                        break
                if mixer is not None:
                    break
            if mixer is None:
                raise ValueError("bootstrap mixer not found")
            external_ref = None
            for ref in key9_dex.methods:
                if ref.class_desc == mixer.ref.class_desc:
                    continue
                if ref.proto.return_type == "[B" and ref.proto.params == ("[B",):
                    external_ref = ref
                    break
            if external_ref is None:
                raise ValueError("bootstrap external helper not found")
            public_dex = _find_public_dex(paths, external_ref.class_desc,
                                          external_ref.name)
            if public_dex is None:
                raise ValueError("public helper DEX not found")
            native_ref = None
            for cls in key9_dex.classes.values():
                for method in cls.methods:
                    if method.code is None and method.access_flags & 0x0100 \
                            and method.ref.proto.return_type == "[B" \
                            and not method.ref.proto.params:
                        native_ref = method.ref
                        break
                if native_ref is not None:
                    break

            def native_resolver(ref, _args, _data=native_data, _nref=native_ref):
                if _nref is not None:
                    if ref.class_desc == _nref.class_desc \
                            and ref.name == _nref.name and ref.proto == _nref.proto:
                        arr = dalvik.Array("B", 32)
                        arr.items = list(_data)
                        return arr
                    return None
                if ref.proto.return_type == "[B" and not ref.proto.params:
                    arr = dalvik.Array("B", 32)
                    arr.items = list(_data)
                    return arr
                return None

            interpreter = dalvik.Interpreter(external_dexes=[public_dex],
                                             native_resolver=native_resolver)
            first_param = mixer.ref.proto.params[0] if mixer.ref.proto.params else "[I"
            if first_param == "[I":
                arg = dalvik.Array("I", 8)
                interpreter.call_method(mixer, [arg])
                premix = struct.pack("<8I", *[int(x) & 0xFFFFFFFF for x in arg.items])
            else:
                arg = dalvik.Array("B", 32)
                arg.items = [0] * 32
                interpreter.call_method(mixer, [arg])
                premix = bytes(x & 0xFF for x in arg.items[:32])
            loader_key = premix
            resource9_meta = {"bootstrap": True}
        except Exception as exc:
            resource9_meta = {"error": str(exc)}
    if loader_key is None:
        raise ValueError(f"resource-9 loader key not derived: {resource9_meta}")

    mixed = native.mix_prk(pre_seed, loader_key)
    l1 = _prf_blocks(mixed, L1_LABEL, 64)
    l2 = _prf_blocks(l1[:32], L2_LABEL, 64)
    l3 = _prf_blocks(l2[:32], L3_LABEL, 64)
    header = _prf_blocks(l1[32:64], None, 44)
    table_header = _prf_blocks(pre_seed, REGISTRY_INFO, 44)
    string_header = _prf_blocks(l3[32:64], None, 66)
    decryptor = None
    string_meta = {}
    if info.string_handler_off is not None:
        try:
            table_blob = None
            for key, entry in entries_map.items():
                if len(entry) < 0x90:
                    continue
                try:
                    cipher = ChaCha20_Poly1305.new(key=string_header[:32],
                                                   nonce=string_header[32:44])
                    candidate = cipher.decrypt_and_verify(entry[:-16], entry[-16:])
                except Exception:
                    continue
                try:
                    count, offsets = _parse_table_offsets(candidate)
                except Exception:
                    continue
                table_blob = candidate
                decryptor = C1StringDecryptor(
                    core, analyzer, info.string_handler_off,
                    table_blob, offsets, string_header,
                )
                string_meta = {"registry_key": key, "count": count}
                break
        except Exception as exc:
            string_meta = {"error": str(exc)}
    return header, table_header, string_header, decryptor, {
        "l1": l1.hex(), "l2": l2.hex(), "l3": l3.hex(),
        "loader_key": loader_key.hex(), "mixed_seed": mixed.hex(),
        "resource9": resource9_meta, "strings": string_meta,
    }


def _derive_native_uncached(apk_path: str, blobs: dict[str, bytes],
                            context: str, paths: list[str]
                            ) -> NativeDerivation | None:
    lib = native.extract_libdexprotector(paths)
    if lib is None:
        return None
    raw_core = native.unpack_outer_core(lib)
    core = native.InnerCore(raw_core)
    analyzer = _Analyzer(core)
    info = _analyze_core(core, analyzer)

    # Run the ELF constructors (they initialize runtime tables/state) and
    # install a synthetic auxv table so crypto helpers take the software path.
    _run_init_array(core, info.init_array)
    _setup_auxv(core, info.auxv_global_off)

    # 1. Top PRK.  Apply only the message toggles whose functions are reachable
    # from the entry before the top-HMAC call.
    msg = bytearray(core.read(core.base + info.message_off, 0x40))
    active_toggles = _active_pre_top_toggles(analyzer, core, info)
    for disp, value in active_toggles:
        if 0 <= disp < len(msg):
            msg[disp] ^= value
    static32 = core.read(core.base + info.static32_off, 0x20)
    prk = hmac.new(static32, bytes(msg), hashlib.sha256).digest()

    # 2. APK signature stage.
    signing = _apk_signing_pairs(context)
    if signing is None:
        raise ValueError("APK signing block not found")
    pairs, ids = signing
    pairs_buf = core.alloc(len(pairs))
    core.write(pairs_buf, pairs)
    sig_ok = False
    scheme_order = list(info.schemes) or [SCHEME_V3, SCHEME_V2]
    for scheme in scheme_order + [s for s in (SCHEME_V3, SCHEME_V2)
                                  if s not in scheme_order]:
        if ids and scheme not in ids:
            continue
        prk_buf = core.alloc(0x20)
        core.write(prk_buf, prk)
        ret = core.call(info.sig_mix_off,
                        [prk_buf, pairs_buf, len(pairs), scheme],
                        count=500_000_000)
        if ret & 1:
            prk = bytes(core.read(prk_buf, 0x20))
            sig_ok = True
            break
    if not sig_ok:
        raise ValueError("APK signature stage failed")

    # 3. Resource stage: mix the first N public classes*.dex prefixes.
    entries = _public_dex_entries(context)
    count = len(entries)
    if info.resource_count_off is not None:
        try:
            count = struct.unpack(
                "<I", core.read(core.base + info.resource_count_off, 4)
            )[0]
        except Exception:
            count = len(entries)
    for _name, data in entries[:max(0, count)]:
        prk = native.mix_prk(prk, data[:0x400])

    # 4. Core self-hash stage (emulated on the wiped image).
    core.apply_loader_wipe()
    prk_buf = core.alloc(0x20)
    core.write(prk_buf, prk)
    core.call(info.core_stage_off, [prk_buf], count=800_000_000)
    final_prk = bytes(core.read(prk_buf, 0x20))

    # 5. Registry index + entries from the trailing AEAD frame of assets.dat.
    entries_map = None
    asset_blob = None
    for _asset_name, blob in blobs.items():
        parsed = _decrypt_registry_index(blob, final_prk)
        if parsed is not None:
            entries_map, asset_blob = parsed
            break

    if entries_map is None:
        # Classic layout: derive the Java key from the public stub's
        # embedded key-helper bundle, mix it into the post-self-hash seed and
        # try the classic container/string derivation on each shipped blob.
        for java_key in _classic_java_keys(analyzer, core, info, contexts=paths):
            classic_seed = native.mix_prk(final_prk, java_key)
            derived = _derive_classic(apk_path, blobs, context, paths, core,
                                      analyzer, info, classic_seed)
            if derived is not None:
                derived.info["auxv_global_off"] = info.auxv_global_off
                derived.info["final_prk"] = final_prk.hex()
                derived.info["java_key"] = java_key.hex()
                return derived
        raise ValueError("assets container registry index not found")

    # 6. AEAD / L1-L2-L3 family (bootstrap resource-9 DEX, loader key ladder).
    if info.resource9_label is not None and 9 in entries_map:
        header, table_header, string_header, _dec, meta = \
            _derive_aead_from_seed(core, analyzer, info, final_prk,
                                   entries_map, asset_blob, paths)
        return NativeDerivation(
            header=header,
            decryptor=_dec,
            asset_sha256=hashlib.sha256(asset_blob).hexdigest(),
            table_header=table_header,
            string_header=string_header,
            kind="native" if _dec is not None else "aead",
            info={
                "entry": core.entry_offset,
                "final_prk": final_prk.hex(),
                "header": {"kind": "aead"},
                "strings": meta,
                "features": [f.label for f in info.features],
            },
        )

    # 7. S-family (key-9 bundle + dispatcher features + native s() decoder).
    if info.bundle_decrypt_off is None or info.wt_off is None:
        raise ValueError("key-9 bundle decryptor / native wt() not found")
    static64 = core.read(core.base + info.static64_off, 0x40)
    if 9 not in entries_map:
        raise ValueError("registry entry 9 (helper DEX) missing")
    e9 = entries_map[9]
    if len(e9) < 0x5C:
        raise ValueError("registry entry 9 too small")
    h9 = hmac.new(e9[:0x20], static64, hashlib.sha256).digest()
    h9_buf = core.alloc(0x20)
    core.write(h9_buf, h9)
    idata = e9[0x20:]
    idata_buf = core.alloc(len(idata))
    core.write(idata_buf, idata)
    out_ptr = core.alloc(8, zero=True)
    out_len = core.alloc(8, zero=True)
    ret = core.call(info.bundle_decrypt_off,
                    [h9_buf, idata_buf, len(idata), out_ptr, out_len],
                    count=500_000_000)
    if ret != 0:
        raise ValueError(f"key-9 bundle decrypt failed ({ret:#x})")
    k9_ptr = core.u64(out_ptr)
    k9_len = core.u64(out_len)
    if not k9_ptr or not 0 < k9_len < (8 << 20):
        raise ValueError("key-9 decrypt returned no DEX")
    key9_dex = dalvik.DexFile(core.read(k9_ptr, k9_len))

    wt_ret = core.call(info.wt_off, [core.env, 0], count=20_000_000)
    wt_bytes = core.jni_arrays.get(wt_ret)
    if not wt_bytes or len(wt_bytes) < 32:
        raise ValueError("native wt() returned no 32-byte constant")
    wt_data = bytes(wt_bytes[:32])

    mixer = None
    candidates = []
    for cls in key9_dex.classes.values():
        for method in cls.methods:
            if method.code is None or method.ref.name in ("<init>", "<clinit>"):
                continue
            if method.access_flags & 0x0008:
                candidates.append((cls, method))
    for cls, method in candidates:
        if method.ref.proto.params and method.ref.proto.params[0] in ("[I", "[B"):
            mixer = method
            break
    if mixer is None and candidates:
        mixer = candidates[0][1]
    if mixer is None:
        raise ValueError("Dalvik mixer method not found in key-9 DEX")
    external_ref = None
    for ref in key9_dex.methods:
        if ref.class_desc == mixer.ref.class_desc:
            continue
        if ref.proto.return_type == "[B" and ref.proto.params == ("[B",):
            external_ref = ref
            break
    if external_ref is None:
        raise ValueError("external byte-array helper reference not found")
    public_dex = _find_public_dex(paths, external_ref.class_desc,
                                  external_ref.name)
    if public_dex is None:
        raise ValueError("public helper DEX not found")
    native_ref = None
    for cls in key9_dex.classes.values():
        for method in cls.methods:
            if method.code is None and method.access_flags & 0x0100 \
                    and method.ref.proto.return_type == "[B" \
                    and not method.ref.proto.params:
                native_ref = method.ref
                break
        if native_ref is not None:
            break

    def native_resolver(ref, _args):
        if native_ref is not None:
            if ref.class_desc == native_ref.class_desc \
                    and ref.name == native_ref.name \
                    and ref.proto == native_ref.proto:
                arr = dalvik.Array("B", 32)
                arr.items = list(wt_data)
                return arr
            return None
        if ref.proto.return_type == "[B" and not ref.proto.params:
            arr = dalvik.Array("B", 32)
            arr.items = list(wt_data)
            return arr
        return None

    interpreter = dalvik.Interpreter(external_dexes=[public_dex],
                                     native_resolver=native_resolver)
    first_param = mixer.ref.proto.params[0] if mixer.ref.proto.params else "[I"
    if first_param == "[I":
        arg = dalvik.Array("I", 8)
        interpreter.call_method(mixer, [arg])
        premix_data = struct.pack("<8I", *[int(x) & 0xFFFFFFFF for x in arg.items])
    elif first_param == "[B":
        arg = dalvik.Array("B", 32)
        arg.items = [0] * 32
        interpreter.call_method(mixer, [arg])
        premix_data = bytes(x & 0xFF for x in arg.items[:32])
    else:
        raise ValueError(f"unsupported mixer parameter {first_param}")
    if len(premix_data) != 32:
        raise ValueError("mixer did not produce 32 bytes")
    pre_dispatch_prk = native.mix_prk(final_prk, premix_data)

    feature_states = []
    prk = pre_dispatch_prk
    for feature in info.features:
        if not 0 <= feature.gate_addr < len(core.raw):
            continue
        bit = (core.raw[feature.gate_addr] >> feature.gate_bit) & 1
        enabled = (bit == 1) if feature.gate_is_tbz else (bit == 0)
        if not enabled:
            continue
        out64 = native.hkdf_expand(prk, struct.pack("<Q", feature.label), 0x40)
        prk_next = out64[:32]
        feature_buf = out64[32:]
        feature_states.append((feature, feature_buf, prk))
        prk = prk_next

    header = None
    header_meta = {}
    for feature, feature_buf, _prk_before in feature_states:
        k0 = native.hkdf_expand(feature_buf, b"", 0x20)
        for key, entry in entries_map.items():
            if len(entry) < 0x3C:
                continue
            keyblock = native.keyed_hash(core, k0, entry[:0x30], 0x28,
                                         info.keyed_hash_off)
            if len(keyblock) < 0x28:
                continue
            size_hint = struct.unpack_from("<I", keyblock, 0x20)[0]
            if not (0x1000 <= size_hint <= 0x4000000):
                continue
            candidate = keyblock[:32] + entry[0x30:0x3C]
            if _header_validates(asset_blob, candidate):
                header = candidate
                header_meta = {"feature": feature.label, "registry_key": key}
                break
        if header is not None:
            break
    if header is None:
        raise ValueError("failed to derive container header")

    decryptor = None
    string_meta = {}
    try:
        for feature, feature_buf, _prk_before in feature_states:
            key_nonce = native.hkdf_expand(feature_buf, b"", 0x42)
            if len(key_nonce) < 0x42:
                continue
            for key, entry in entries_map.items():
                if len(entry) < 0x90:
                    continue
                try:
                    cipher = ChaCha20_Poly1305.new(key=key_nonce[:32],
                                                   nonce=key_nonce[32:44])
                    table_blob = cipher.decrypt_and_verify(entry[:-16], entry[-16:])
                except Exception:
                    continue
                try:
                    count, offsets = _parse_table_offsets(table_blob)
                except Exception:
                    continue
                if not feature.handler:
                    continue
                decryptor = NativeStringDecryptor(
                    core, 0, table_blob, 0, offsets, key_nonce,
                    feature.handler, analyzer,
                )
                string_meta = {
                    "feature": feature.label,
                    "registry_key": key,
                    "count": count,
                }
                break
            if decryptor is not None:
                break
    except Exception as exc:
        string_meta = {"error": str(exc)}

    return NativeDerivation(
        header=header,
        decryptor=decryptor,
        asset_sha256=hashlib.sha256(asset_blob).hexdigest() if asset_blob else None,
        info={
            "entry": core.entry_offset,
            "final_prk": final_prk.hex(),
            "pre_dispatch_prk": pre_dispatch_prk.hex(),
            "header": header_meta,
            "strings": string_meta,
            "features": [f.label for f, _b, _p in feature_states],
        },
    )


def _function_bounds(analyzer: _Analyzer, start: int) -> tuple[int, int]:
    """Return a conservative ``[start, end)`` range for the function at
    ``start``.  Function boundaries are inferred from prologues following a
    terminator, because some entry functions contain internal returns."""
    insns = analyzer.insns
    idx = bisect.bisect_left(analyzer.addrs, start)
    end = min(analyzer.text_len, start + 0x4000)
    prev_term = False
    for cur in insns[idx + 1:]:
        if cur.address >= end:
            break
        if prev_term:
            is_prologue = (
                (cur.mnemonic == "stp" and "x29, x30" in cur.op_str)
                or (cur.mnemonic == "str" and cur.op_str.startswith("x30, [sp"))
                or (cur.mnemonic == "sub" and cur.op_str.startswith("sp, sp,"))
                or (cur.mnemonic == "mov" and cur.op_str == "x29, sp")
            )
            if is_prologue:
                end = cur.address
                break
        prev_term = cur.mnemonic in ("ret", "br")
    return start, end


def _message_toggle_sites(analyzer: _Analyzer, message_off: int,
                          disp: int) -> list[int]:
    """Return ``strb`` sites that write ``disp`` relative to the message."""
    sites: list[int] = []
    for idx, insn in enumerate(analyzer.insns):
        if insn.mnemonic != "strb" or len(insn.ops) < 2 \
                or insn.ops[1].type != ARM64_OP_MEM \
                or insn.ops[1].mem.disp != disp:
            continue
        base_name = insn.insn.reg_name(insn.ops[1].mem.base) \
            if insn.ops[1].mem.base else ""
        for back in range(idx - 1, max(-1, idx - 0x400), -1):
            prev = analyzer.insns[back]
            if prev.mnemonic == "adr" and len(prev.ops) == 2 \
                    and prev.ops[0].type == ARM64_OP_REG \
                    and prev.ops[1].type == ARM64_OP_IMM \
                    and prev.insn.reg_name(prev.ops[0].reg) == base_name \
                    and prev.ops[1].imm == message_off:
                sites.append(insn.address)
                break
    return sites


def _active_pre_top_toggles(analyzer: _Analyzer, core: native.InnerCore,
                            info: _CoreInfo) -> list[tuple[int, int]]:
    if not info.message_toggles:
        return []
    # Find the top-HMAC call and the direct call targets preceding it.
    top_call = None
    for call in analyzer.analyze_calls(core.entry_offset, 0x1800):
        args = call.args
        if args.get("x0") and args["x0"][0] == "addr" \
                and args.get("x1") == ("imm", 0x20) \
                and args.get("x2") and args["x2"][0] == "addr" \
                and args.get("x3") == ("imm", 0x40):
            top_call = call
            break
    if top_call is None:
        return []
    calls = analyzer.analyze_calls(
        core.entry_offset,
        max(0x40, top_call.address - core.entry_offset + 4),
    )
    seeds = []
    for call in calls:
        if call.address >= top_call.address:
            break
        if call.target and 0x1000 <= call.target < analyzer.text_len:
            seeds.append(call.target)
    # Build pre-top reachability with accurate function bounds.
    visited: set[int] = set()
    queue = list(seeds)
    for _depth in range(3):
        next_queue = []
        for target in queue:
            if target in visited or not 0x1000 <= target < analyzer.text_len:
                continue
            visited.add(target)
            lo, hi = _function_bounds(analyzer, target)
            for insn in analyzer.window(lo, hi - lo):
                if insn.mnemonic == "bl" and insn.ops \
                        and insn.ops[0].type == ARM64_OP_IMM:
                    next_queue.append(insn.ops[0].imm)
                elif insn.mnemonic == "adr" and len(insn.ops) == 2 \
                        and insn.ops[1].type == ARM64_OP_IMM:
                    val = insn.ops[1].imm
                    if 0x1000 <= val < analyzer.text_len:
                        next_queue.append(val)
        queue = next_queue
    spans = []
    for target in visited:
        lo, hi = _function_bounds(analyzer, target)
        spans.append((lo, hi))
    active = []
    for disp, value in info.message_toggles:
        sites = _message_toggle_sites(analyzer, info.message_off, disp)
        if any(lo <= site < hi for site in sites for lo, hi in spans):
            active.append((disp, value))
            continue
        if any(core.entry_offset <= site < top_call.address for site in sites):
            active.append((disp, value))
    return active


def _native_key_bytes(core: native.InnerCore,
                      info: _CoreInfo) -> bytes | None:
    """Return the 32-byte native constant used by the key-9/DEX helpers."""
    if info.wt_off is not None:
        try:
            ret = core.call(info.wt_off, [core.env, 0], count=20_000_000)
            arr = core.jni_arrays.get(ret)
            if arr and len(arr) >= 32:
                return bytes(arr[:32])
        except Exception:
            pass
    if info.native_key_off is not None:
        try:
            return core.read(core.base + info.native_key_off, 32)
        except Exception:
            pass
    return None


def _classic_java_keys(analyzer: _Analyzer, core: native.InnerCore,
                       info: _CoreInfo, contexts: list[str]) -> list[bytes]:
    """Derive classic-family Java key(s) from public DEX static arrays.

    The public stub carries a large static byte[] field.  Its first 0x20
    bytes are the key for a keyed bundle, and the remaining bytes decrypt to
    a helper DEX whose ``iq``/mixer method calls the registered native
    constant and a public byte->byte transform.  No field names, method names,
    or build constants are hardcoded here.
    """
    if info.bundle_decrypt_off is None or info.static64_off is None:
        return []
    public_dexes: list[dalvik.DexFile] = []
    candidates: list[bytes] = []
    for path in contexts:
        for _name, data in _public_dex_entries(path):
            try:
                dex = dalvik.DexFile(data)
            except Exception:
                continue
            public_dexes.append(dex)
            try:
                for _ref, blob in dalvik.static_byte_arrays(dex):
                    if len(blob) >= 0x20 and blob not in candidates:
                        candidates.append(blob)
            except Exception:
                continue
    if not candidates:
        return []
    static64 = core.read(core.base + info.static64_off, 0x40)
    native_data = _native_key_bytes(core, info)
    keys: list[bytes] = []

    for blob_field in candidates:
        bundle_key = hmac.new(blob_field[:0x20], static64,
                              hashlib.sha256).digest()
        data = blob_field[0x20:]
        key_buf = core.alloc(0x20)
        core.write(key_buf, bundle_key)
        data_buf = core.alloc(len(data))
        core.write(data_buf, data)
        out_ptr = core.alloc(8, zero=True)
        out_len = core.alloc(8, zero=True)
        try:
            ret = core.call(
                info.bundle_decrypt_off,
                [key_buf, data_buf, len(data), out_ptr, out_len],
                count=900_000_000,
            )
        except Exception:
            continue
        if ret != 0:
            continue
        ptr = core.u64(out_ptr)
        length = core.u64(out_len)
        if not ptr or not 0 < length < (8 << 20):
            continue
        helper_blob = core.read(ptr, length)
        if helper_blob[:4] != b"dex\n":
            continue
        try:
            helper_dex = dalvik.DexFile(helper_blob)
        except Exception:
            continue

        native_refs = set()
        mixers = []
        for cls in helper_dex.classes.values():
            for method in cls.methods:
                if method.code is None:
                    if method.access_flags & 0x0100 \
                            and method.ref.proto.return_type == "[B" \
                            and not method.ref.proto.params:
                        native_refs.add((method.ref.class_desc,
                                         method.ref.name,
                                         method.ref.proto.return_type,
                                         method.ref.proto.params))
                    continue
                if method.ref.name in ("<init>", "<clinit>"):
                    continue
                params = method.ref.proto.params
                if not (method.access_flags & 0x0008):
                    continue
                if params and params[0] in ("[I", "[B"):
                    mixers.append(method)
                elif not params and method.ref.proto.return_type in ("[B", "[I"):
                    mixers.append(method)
        if not mixers:
            continue

        def native_resolver(ref, _args, _native_data=native_data,
                            _native_refs=native_refs):
            if _native_data is None:
                return None
            for class_desc, name, rtype, params in _native_refs:
                if ref.class_desc == class_desc and ref.name == name \
                        and ref.proto.return_type == rtype \
                        and ref.proto.params == params:
                    arr = dalvik.Array("B", 32)
                    arr.items = list(_native_data)
                    return arr
            return None

        interpreter = dalvik.Interpreter(external_dexes=public_dexes,
                                         native_resolver=native_resolver)
        for mixer in mixers:
            params = mixer.ref.proto.params
            try:
                if params and params[0] == "[I":
                    arg = dalvik.Array("I", 8)
                    arg.items = [0] * 8
                    result = interpreter.call_method(mixer, [arg],
                                                     helper_dex)
                    source = result if isinstance(result, dalvik.Array) else arg
                    if not isinstance(source, dalvik.Array) \
                            or len(source.items) < 8:
                        continue
                    key_bytes = struct.pack(
                        "<8I", *[int(x) & 0xFFFFFFFF for x in source.items[:8]]
                    )
                elif params and params[0] == "[B":
                    arg = dalvik.Array("B", 32)
                    arg.items = [0] * 32
                    result = interpreter.call_method(mixer, [arg],
                                                     helper_dex)
                    source = result if isinstance(result, dalvik.Array) else arg
                    if not isinstance(source, dalvik.Array) \
                            or len(source.items) < 32:
                        continue
                    key_bytes = bytes(x & 0xFF for x in source.items[:32])
                elif not params:
                    result = interpreter.call_method(mixer, [], helper_dex)
                    if isinstance(result, dalvik.Array):
                        raw = [int(x) & 0xFF for x in result.items]
                        if len(raw) < 32:
                            continue
                        key_bytes = bytes(raw[:32])
                    elif isinstance(result, (bytes, bytearray)) \
                            and len(result) >= 32:
                        key_bytes = bytes(result[:32])
                    else:
                        continue
                else:
                    continue
            except Exception:
                continue
            if len(key_bytes) == 32 and key_bytes not in keys:
                keys.append(key_bytes)
    return keys


def _classic_java_key(analyzer: _Analyzer, core: native.InnerCore,
                      info: _CoreInfo, contexts: list[str]) -> bytes | None:
    """Compatibility wrapper returning the first classic Java key."""
    keys = _classic_java_keys(analyzer, core, info, contexts)
    return keys[0] if keys else None


def _decrypt_registry_index(blob: bytes, final_prk: bytes):
    if len(blob) < 0x40:
        return None
    ln = blob[-1]
    if ln == 0 or ln + 0x11 > len(blob):
        return None
    ct = blob[-17 - ln:-17]
    tag = blob[-17:-1]
    key_nonce = native.hkdf_expand(
        final_prk, struct.pack("<Q", REGISTRY_INFO), 0x2C
    )
    try:
        cipher = ChaCha20_Poly1305.new(key=key_nonce[:32],
                                       nonce=key_nonce[32:44])
        cipher.update(bytes([ln]))
        plain = cipher.decrypt_and_verify(ct, tag)
    except Exception:
        return None
    try:
        pos = 0
        count, pos = _uleb(plain, pos)
        if not 1 <= count <= 64:
            return None
        records = []
        for _ in range(count):
            key = plain[pos]
            pos += 1
            size, pos = _uleb(plain, pos)
            records.append((key, size))
        if pos != len(plain):
            return None
        entries = {}
        offset = 0
        for key, size in records:
            entries[key] = blob[offset:offset + size]
            offset += size
        if offset != len(blob) - 0x11 - ln:
            return None
        return entries, blob
    except (IndexError, ValueError):
        return None


def _uleb(data: bytes, pos: int) -> tuple[int, int]:
    value = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("truncated uleb")
        byte = data[pos]
        pos += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, pos
        shift += 7
        if shift > 35:
            raise ValueError("uleb overflow")


def _find_public_dex(paths: list[str], class_desc: str,
                     method_name: str) -> dalvik.DexFile | None:
    for path in paths:
        try:
            with zipfile.ZipFile(path) as zf:
                for name in _public_dex_names(zf):
                    data = zf.read(name)
                    if b"dex\n" != data[:4]:
                        continue
                    # Quick pre-filter before the full parse.
                    if class_desc.encode() not in data:
                        continue
                    try:
                        dex_file = dalvik.DexFile(data)
                    except Exception:
                        continue
                    cls = dex_file.classes.get(class_desc)
                    if cls is not None and cls.find_method(method_name):
                        return dex_file
        except (OSError, zipfile.BadZipFile, KeyError):
            continue
    return None
