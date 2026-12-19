"""Native-code emulation helpers for DexProtector's outer loader and core.

This module runs the *shipped* ARM64 code inside Unicorn instead of
reimplementing each DexProtector build's custom ciphers, decompressors and
keyed hashes.  It covers:

* unpacking the encrypted payload of ``libdexprotector.so`` (outer loader),
* relocating the decompressed inner core (RELR / RELA),
* resolving the core's imported symbols to stubs,
* calling arbitrary core functions with a small heap and syscall shim,
* a minimal fake JNIEnv used to drive the core's native string/native-key
  helpers.

Only static bytes from the APK are used; no Android runtime is involved.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
import zipfile
from dataclasses import dataclass

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from unicorn import (
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_HOOK_MEM_FETCH_UNMAPPED,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MODE_ARM,
    UC_PROT_ALL,
    Uc,
    UcError,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
)

# ---------------------------------------------------------------------------
# Small ELF helpers

PT_LOAD = 1
PT_DYNAMIC = 2
DT_NULL = 0
DT_PLTRELSZ = 2
DT_STRTAB = 5
DT_SYMTAB = 6
DT_RELA = 7
DT_RELASZ = 8
DT_RELAENT = 9
DT_STRSZ = 10
DT_SYMENT = 11
DT_JMPREL = 0x17
DT_INIT_ARRAY = 0x19
DT_FINI_ARRAY = 0x1A
DT_INIT_ARRAYSZ = 0x1B
DT_FINI_ARRAYSZ = 0x1C
DT_RELRSZ = 0x23
DT_RELR = 0x24
DT_RELRENT = 0x25

R_AARCH64_RELATIVE = 1027


def _u16(data, off):
    return struct.unpack_from("<H", data, off)[0]


def _u32(data, off):
    return struct.unpack_from("<I", data, off)[0]


def _u64(data, off):
    return struct.unpack_from("<Q", data, off)[0]


@dataclass
class ProgramHeader:
    type: int
    flags: int
    offset: int
    vaddr: int
    filesz: int
    memsz: int


def parse_program_headers(data: bytes) -> list[ProgramHeader]:
    phoff = _u64(data, 0x20)
    phentsize = _u16(data, 0x36)
    phnum = _u16(data, 0x38)
    out = []
    for index in range(phnum):
        off = phoff + index * phentsize
        p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, _ = \
            struct.unpack_from("<IIQQQQQQ", data, off)
        out.append(ProgramHeader(p_type, p_flags, p_offset, p_vaddr,
                                 p_filesz, p_memsz))
    return out


def parse_sections(data: bytes) -> list[dict]:
    shoff = _u64(data, 0x28)
    shentsize = _u16(data, 0x3A)
    shnum = _u16(data, 0x3C)
    shstrndx = _u16(data, 0x3E)
    if not shoff or not shnum or shstrndx >= shnum:
        return []
    shstr_off = _u64(data, shoff + shstrndx * shentsize + 0x18)
    sections = []
    for index in range(shnum):
        off = shoff + index * shentsize
        fields = struct.unpack_from("<IIQQQQIIQQ", data, off)
        name_off = fields[0]
        end = data.find(b"\0", shstr_off + name_off)
        name = data[shstr_off + name_off:end].decode("utf-8", "replace")
        sections.append({
            "name": name,
            "type": fields[1],
            "addr": fields[3],
            "offset": fields[4],
            "size": fields[5],
            "link": fields[6],
            "entsize": fields[9],
        })
    return sections


def build_vaddr_image(data: bytes) -> tuple[bytearray, list[ProgramHeader]]:
    loads = [ph for ph in parse_program_headers(data) if ph.type == PT_LOAD]
    if not loads:
        raise ValueError("ELF has no PT_LOAD segments")
    size = max(ph.vaddr + ph.memsz for ph in loads)
    image = bytearray(size)
    for ph in loads:
        image[ph.vaddr:ph.vaddr + ph.filesz] = data[ph.offset:ph.offset + ph.filesz]
    return image, loads


def relative_relocations(data: bytes, image: bytearray) -> list[tuple[int, int]]:
    """Return ``(offset, addend)`` for R_AARCH64_RELATIVE entries."""
    out: list[tuple[int, int]] = []
    for sec in parse_sections(data):
        if sec["name"] == ".rela.dyn":
            for pos in range(sec["offset"], sec["offset"] + sec["size"], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", data, pos)
                if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
                    out.append((r_off, r_add))
    if out:
        return out
    # Fallback: dynamic tags in the ELF image.
    tags = _dynamic_tags(image)
    rela = tags.get(DT_RELA, [0])[0]
    relasz = tags.get(DT_RELASZ, [0])[0]
    ent = tags.get(DT_RELAENT, [24])[0] or 24
    for pos in range(rela, rela + relasz, ent):
        r_off, r_info, r_add = struct.unpack_from("<QQq", image, pos)
        if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
            out.append((r_off, r_add))
    return out


def _dynamic_tags(image: bytes) -> dict[int, list[int]]:
    for off in range(0, len(image) - 0x30, 8):
        pairs = []
        for i in range(0, 0x200, 16):
            if off + i + 16 > len(image):
                break
            tag, val = struct.unpack_from("<QQ", image, off + i)
            if tag == DT_NULL:
                break
            if tag > 0x30 and not (0x6FFFF000 <= tag <= 0x6FFFFFFF):
                pairs = None
                break
            pairs.append((tag, val))
        else:
            pairs = None
        if pairs and len(pairs) >= 6:
            tags: dict[int, list[int]] = {}
            for tag, val in pairs:
                tags.setdefault(tag, []).append(val)
            return tags
    return {}


def _decode_relr(image: bytearray, base: int,
                 relr: int, relrsz: int) -> list[int]:
    entries = struct.unpack_from("<%dQ" % (relrsz // 8), image, relr)
    offsets: list[int] = []
    where = 0
    for entry in entries:
        if entry & 1 == 0:
            offsets.append(entry)
            where = entry + 8
        else:
            for bit in range(1, 64):
                if (entry >> bit) & 1:
                    offsets.append(where + 8 * (bit - 1))
            where += 8 * 63
    for off in offsets:
        val = _u64(image, off)
        struct.pack_into("<Q", image, off, (val + base) & 0xFFFFFFFFFFFFFFFF)
    return offsets


@dataclass
class InnerCoreInfo:
    image: bytes
    tags: dict[int, list[int]]
    dynamic_offset: int
    entry_offset: int
    got_imports: list[tuple[int, str]]
    relocation_offsets: list[int]


def _symbol_name(image: bytes, strtab: int, symtab: int, syment: int,
                 index: int) -> str:
    if not index or not symtab or not strtab:
        return ""
    off = symtab + index * (syment or 24)
    if off + 4 > len(image):
        return ""
    name_off = _u32(image, off)
    end = image.find(b"\0", strtab + name_off)
    if end < 0:
        return ""
    return image[strtab + name_off:end].decode("utf-8", "replace")


# ---------------------------------------------------------------------------
# Outer loader unpacking


def extract_libdexprotector(paths: list[str]) -> bytes | None:
    """Return the arm64 ``libdexprotector.so`` bytes from APK(s)."""
    candidates = []
    for path in paths:
        try:
            with zipfile.ZipFile(path) as zf:
                for name in zf.namelist():
                    if name.endswith("libdexprotector.so") and name.startswith("lib/"):
                        data = zf.read(name)
                        if name.startswith("lib/arm64-v8a/"):
                            return data
                        candidates.append(data)
        except (OSError, zipfile.BadZipFile, KeyError):
            continue
    if candidates:
        # Kept for rare APKs with a non-standard ABI path.
        return candidates[0]
    return None


def _find_outer_loader(image: bytearray, data: bytes):
    sections = parse_sections(data)
    init_addr = init_size = 0
    for sec in sections:
        if sec["name"] == ".init_array":
            init_addr, init_size = sec["addr"], sec["size"]
            break
    if not init_addr:
        tags = _dynamic_tags(image)
        init_addr = tags.get(DT_INIT_ARRAY, [0])[0]
        init_size = tags.get(DT_INIT_ARRAYSZ, [0])[0]
    if not init_addr or not init_size:
        raise ValueError("outer loader has no init_array")
    constructor = _u64(image, init_addr)
    if constructor >= len(image):
        constructor &= 0xFFFFFFFFFFFFFFFF
    def raw_bls(start, length):
        out = []
        end = min(len(image), start + length)
        for addr in range(start, end - 3, 4):
            word = _u32(image, addr)
            if (word >> 26) == 0x25:
                imm = word & 0x03FFFFFF
                if imm & 0x02000000:
                    imm -= 0x04000000
                out.append((addr, addr + imm * 4))
        return out

    cons_bls = raw_bls(constructor, 0x140)
    if not cons_bls:
        raise ValueError("outer loader constructor has no call")
    loader = cons_bls[0][1]
    loader_bls = raw_bls(loader, 0x160)
    if len(loader_bls) < 4:
        raise ValueError("outer loader call pattern not recognised")
    auxv_fn = loader_bls[0][1]
    rdebug_fn = loader_bls[1][1]
    parser_call, parser_fn = loader_bls[2]
    reloc_call, reloc_fn = loader_bls[3]
    return loader, auxv_fn, rdebug_fn, parser_call, parser_fn, reloc_call, reloc_fn


def unpack_outer_core(lib_data: bytes, *, verbose: bool = False) -> bytes:
    """Emulate the outer loader and return the decompressed inner core image.

    The returned bytes are the inner core mapped at offset 0 (base-relative),
    before RELR/RELA relocations are applied.
    """
    if len(lib_data) < 0x14 or lib_data[:4] != b"\x7fELF":
        raise ValueError("libdexprotector.so is not an ELF image")
    elf_class = lib_data[4]
    machine = struct.unpack_from("<H", lib_data, 18)[0]
    if elf_class != 2 or machine != 183:
        abi = {
            (1, 40): "ELF32 ARM (armeabi-v7a)",
            (1, 3): "ELF32 x86",
            (2, 62): "ELF64 x86-64",
        }.get((elf_class, machine), f"ELF class {elf_class}, machine {machine}")
        raise ValueError(
            f"unsupported libdexprotector.so ABI ({abi}); "
            "only ELF64 AArch64 (arm64-v8a) is supported"
        )
    image, loads = build_vaddr_image(lib_data)
    relocs = relative_relocations(lib_data, image)
    # Apply RELATIVE relocations for a base-0 image to read init_array.
    for r_off, r_add in relocs:
        struct.pack_into("<Q", image, r_off, r_add & 0xFFFFFFFFFFFFFFFF)
    loader, auxv_fn, rdebug_fn, parser_call, parser_fn, reloc_call, reloc_fn = \
        _find_outer_loader(image, lib_data)
    # The constructor selects the 4th PT_LOAD as the encrypted payload.
    payload = loads[3] if len(loads) >= 4 else max(loads, key=lambda p: p.filesz)

    BASE = 0x10000000
    HEAP = 0x40000000
    HEAP_SIZE = 0x4000000
    STACK = 0x70000000
    STACK_SIZE = 0x200000
    FAKE = 0x60000000
    FAKE_SIZE = 0x10000
    RDEBUG = FAKE + 0x1000
    RBRK = FAKE + 0x2000
    AUX = FAKE + 0x3000
    SENTINEL = FAKE + 0x9000

    mapped = bytearray(image)
    for r_off, r_add in relocs:
        struct.pack_into("<Q", mapped, r_off,
                         (BASE + r_add) & 0xFFFFFFFFFFFFFFFF)

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    size = (len(mapped) + 0xFFF) & ~0xFFF
    uc.mem_map(BASE, size, UC_PROT_ALL)
    uc.mem_write(BASE, bytes(mapped))
    uc.mem_map(HEAP, HEAP_SIZE, UC_PROT_ALL)
    uc.mem_map(STACK, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(FAKE, FAKE_SIZE, UC_PROT_ALL)
    # Fake r_debug: [r_debug+0x10] = r_brk points at the Android arm64
    # _dl_debug_state prologue / `ret` (c0 03 5f d6).
    uc.mem_write(RDEBUG + 0x10, struct.pack("<Q", RBRK))
    uc.mem_write(RBRK, bytes.fromhex("c0035fd6"))

    allocs: list[tuple[int, int]] = []
    hp = [HEAP + 0x10000]

    def svc(uc, intno, _user):
        if intno != 2:
            uc.emu_stop()
            return
        x8 = uc.reg_read(UC_ARM64_REG_X8)
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        if x8 == 0xDE:  # mmap
            n = (x1 + 0xFFF) & ~0xFFF
            p = hp[0]
            hp[0] = p + n
            uc.mem_write(p, b"\0" * n)
            allocs.append((p, n))
            uc.reg_write(UC_ARM64_REG_X0, p)
        elif x8 in (0xE2, 0xD7, 0xA7, 0x38, 0x3F, 0x39, 0x40, 0x63):
            if x8 == 0x40:
                uc.reg_write(UC_ARM64_REG_X0,
                             uc.reg_read(UC_ARM64_REG_X2))
            else:
                uc.reg_write(UC_ARM64_REG_X0, 0)
        else:
            if verbose:
                print(f"[outer] unhandled svc {x8:#x}")
            uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFF)

    uc.hook_add(UC_HOOK_INTR, svc)

    stop_at = BASE + parser_call + 4

    def auxv_hook(uc, _address, _size, _user):
        uc.reg_write(UC_ARM64_REG_X0, AUX)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def rdebug_hook(uc, _address, _size, _user):
        uc.reg_write(UC_ARM64_REG_X0, RDEBUG)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    def stop_hook(uc, _address, _size, _user):
        uc.emu_stop()

    uc.hook_add(UC_HOOK_CODE, auxv_hook, begin=BASE + auxv_fn,
                end=BASE + auxv_fn)
    uc.hook_add(UC_HOOK_CODE, rdebug_hook, begin=BASE + rdebug_fn,
                end=BASE + rdebug_fn)
    uc.hook_add(UC_HOOK_CODE, stop_hook, begin=stop_at, end=stop_at)
    uc.reg_write(UC_ARM64_REG_X0, BASE + payload.vaddr)
    uc.reg_write(UC_ARM64_REG_X1, payload.filesz)
    uc.reg_write(UC_ARM64_REG_SP, STACK + STACK_SIZE - 0x1000)
    uc.reg_write(UC_ARM64_REG_LR, SENTINEL)
    try:
        uc.emu_start(BASE + loader, SENTINEL, count=500_000_000)
    except UcError as exc:
        raise ValueError(f"outer loader emulation failed: {exc}") from exc

    for addr, size in allocs:
        data = bytes(uc.mem_read(addr, size))
        pos = data.find(b"\0\0\0\0")
        while pos >= 0:
            if pos + 0x40 <= len(data):
                hdr = data[pos:pos + 0x40]
                if hdr[0:4] == b"\0\0\0\0" and hdr[0xB] == 0x0B \
                        and hdr[0x3F] == 0x0E:
                    seg_len = hdr[0x17] | (hdr[0x1D] << 8) | (hdr[0x25] << 16)
                    if 0x10000 <= seg_len <= 0x800000:
                        # Trim trailing padding zeros if possible, keeping
                        # at least the advertised segment length.
                        return data[pos:]
            pos = data.find(b"\0\0\0\0", pos + 1)
    raise ValueError("outer loader did not produce an inner core image")


# ---------------------------------------------------------------------------
# Inner core emulator


@dataclass
class RelocatedCore:
    image: bytearray
    tags: dict[int, list[int]]
    dynamic_offset: int
    entry_offset: int
    relocations: list[int]
    got_imports: list[tuple[int, str]]


def relocate_inner_core(raw: bytes, base: int) -> RelocatedCore:
    image = bytearray(raw)
    dyn_off = 0
    tags: dict[int, list[int]] = {}
    for off in range(0, len(image) - 0x80, 8):
        pairs = []
        closed = False
        for i in range(0, 0x400, 16):
            if off + i + 16 > len(image):
                break
            tag, val = struct.unpack_from("<QQ", image, off + i)
            if tag == DT_NULL:
                closed = True
                break
            if tag > 0x30 and not (0x6FFFF000 <= tag <= 0x6FFFFFFF):
                break
            pairs.append((tag, val))
        if not closed or len(pairs) < 8:
            continue
        tdict: dict[int, list[int]] = {}
        for tag, val in pairs:
            tdict.setdefault(tag, []).append(val)
        if DT_STRTAB not in tdict or DT_SYMTAB not in tdict or DT_SYMENT not in tdict:
            continue
        if DT_JMPREL not in tdict and DT_RELA not in tdict and DT_RELR not in tdict:
            continue
        if tdict[DT_SYMTAB][0] >= len(image) or tdict[DT_STRTAB][0] >= len(image):
            continue
        dyn_off = off
        tags = tdict
        break
    if not tags:
        raise ValueError("inner core dynamic table not found")

    reloc_offsets: list[int] = []
    if DT_RELR in tags and DT_RELRSZ in tags:
        reloc_offsets += _decode_relr(
            image, base, tags[DT_RELR][0], tags[DT_RELRSZ][0]
        )
    if DT_RELA in tags and DT_RELASZ in tags:
        rela = tags[DT_RELA][0]
        relasz = tags[DT_RELASZ][0]
        ent = tags.get(DT_RELAENT, [24])[0] or 24
        for pos in range(rela, rela + relasz, ent):
            r_off, r_info, r_add = struct.unpack_from("<QQq", image, pos)
            if (r_info & 0xFFFFFFFF) == R_AARCH64_RELATIVE:
                struct.pack_into("<Q", image, r_off,
                                 (base + r_add) & 0xFFFFFFFFFFFFFFFF)
                reloc_offsets.append(r_off)

    strtab = tags[DT_STRTAB][0]
    symtab = tags[DT_SYMTAB][0]
    syment = tags[DT_SYMENT][0] or 24
    got: list[tuple[int, str]] = []
    if DT_JMPREL in tags and DT_PLTRELSZ in tags:
        jmprel = tags[DT_JMPREL][0]
        pltrelsz = tags[DT_PLTRELSZ][0]
        pltrel = tags.get(0x14, [7])[0]
        ent = 24 if pltrel == 7 else 16
        for pos in range(jmprel, jmprel + pltrelsz, ent):
            if ent == 24:
                r_off, r_info, r_add = struct.unpack_from("<QQq", image, pos)
            else:
                r_off, r_info = struct.unpack_from("<QQ", image, pos)
                r_add = 0
            rtype = r_info & 0xFFFFFFFF
            sym = r_info >> 32
            if rtype == R_AARCH64_RELATIVE:
                struct.pack_into("<Q", image, r_off,
                                 (base + r_add) & 0xFFFFFFFFFFFFFFFF)
                reloc_offsets.append(r_off)
            else:
                name = _symbol_name(image, strtab, symtab, syment, sym)
                got.append((r_off, name))

    # The outer loader returns the last DT_FINI_ARRAY pointer (inner JNI_OnLoad).
    entry = 0
    if DT_FINI_ARRAY in tags:
        foff = tags[DT_FINI_ARRAY][0]
        fsize = tags.get(DT_FINI_ARRAYSZ, [8])[0] or 8
        val = _u64(image, foff + fsize - 8)
        entry = val - base if base <= val < base + len(image) else val
    elif DT_INIT_ARRAY in tags:
        ioff = tags[DT_INIT_ARRAY][0]
        val = _u64(image, ioff)
        entry = val - base if base <= val < base + len(image) else val

    return RelocatedCore(image, tags, dyn_off, entry, reloc_offsets, got)


class InnerCore:
    """Unicorn wrapper around a statically unpacked DexProtector inner core."""

    HEAP = 0x50000000
    HEAP_SIZE = 0x4000000
    STACK = 0x60000000
    STACK_SIZE = 0x200000
    STUB = 0x70000000
    STUB_SIZE = 0x10000
    ENV_PAGE = 0x71000000
    ENV_SIZE = 0x10000
    JNI_TABLE = 0x71001000
    JNI_STUB = 0x71002000
    SENTINEL = 0x7F000000

    def __init__(self, raw: bytes, base: int = 0x10000000):
        self.base = base
        self.raw = bytes(raw)
        info = relocate_inner_core(raw, base)
        self.image = info.image
        self.tags = info.tags
        self.dynamic_offset = info.dynamic_offset
        self.entry_offset = info.entry_offset
        self.got_imports = info.got_imports
        self.relocation_offsets = info.relocations

        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        map_size = (len(self.image) + 0xFFF) & ~0xFFF
        self.uc.mem_map(base, map_size, UC_PROT_ALL)
        self.uc.mem_write(base, bytes(self.image))
        self.uc.mem_map(self.HEAP, self.HEAP_SIZE, UC_PROT_ALL)
        self.uc.mem_map(self.STACK, self.STACK_SIZE, UC_PROT_ALL)
        self.uc.mem_map(self.STUB, self.STUB_SIZE, UC_PROT_ALL)
        self.uc.mem_map(self.ENV_PAGE, self.ENV_SIZE, UC_PROT_ALL)
        self.hp = self.HEAP + 0x10000
        self.alloc_sizes: dict[int, int] = {}
        self.captured_strings: list[bytes] = []
        self.current_hash = 0
        self.jni_arrays: dict[int, bytearray] = {}
        self.arena: dict[int, object] = {}
        self.next_handle = 0x1000
        self.vfs: dict[str, bytes] = {}
        self.fds: dict[int, tuple[bytes, int]] = {}
        self.next_fd = 3
        self.verbose = False
        self._setup_stubs()
        self._setup_jni()

    # -- memory helpers ----------------------------------------------------
    def read(self, addr: int, size: int) -> bytes:
        return bytes(self.uc.mem_read(addr, size))

    def write(self, addr: int, data: bytes) -> None:
        self.uc.mem_write(addr, data)

    def u32(self, addr: int) -> int:
        return struct.unpack("<I", self.read(addr, 4))[0]

    def u64(self, addr: int) -> int:
        return struct.unpack("<Q", self.read(addr, 8))[0]

    def apply_loader_wipe(self) -> None:
        """Erase the dynamic metadata the outer loader clears before JNI_OnLoad.

        The core's self-hash stage hashes the whole mapped image, so the bytes
        of the symbol/string, RELR and PLT relocation tables must be zeroed in
        the emulated image just as the loader does on a device.
        """
        ranges: list[tuple[int, int]] = []
        tags = self.tags
        if DT_SYMTAB in tags and DT_STRTAB in tags:
            start = tags[DT_SYMTAB][0]
            end = tags[DT_STRTAB][0] + tags.get(DT_STRSZ, [0])[0]
            if start < end:
                ranges.append((start, end))
        if DT_RELR in tags and DT_RELRSZ in tags:
            start = tags[DT_RELR][0]
            ranges.append((start, start + tags[DT_RELRSZ][0]))
        if DT_JMPREL in tags and DT_PLTRELSZ in tags:
            start = tags[DT_JMPREL][0]
            ranges.append((start, start + tags[DT_PLTRELSZ][0]))
        for start, end in ranges:
            start = max(0, start)
            end = min(len(self.image), end)
            if start >= end:
                continue
            zeros = b"\0" * (end - start)
            self.write(self.base + start, zeros)
            self.image[start:end] = zeros

    def alloc(self, size: int, zero: bool = False) -> int:
        size = max(1, size)
        addr = (self.hp + 15) & ~15
        if addr + size > self.HEAP + self.HEAP_SIZE:
            raise MemoryError("emulator heap exhausted")
        self.hp = (addr + size + 15) & ~15
        if zero:
            self.write(addr, b"\0" * size)
        self.alloc_sizes[addr] = size
        return addr

    def alloc_from(self, size: int, align: int = 0x1000) -> int:
        addr = (self.hp + align - 1) & ~(align - 1)
        if addr + size > self.HEAP + self.HEAP_SIZE:
            raise MemoryError("emulator heap exhausted")
        self.hp = (addr + size + 15) & ~15
        self.write(addr, b"\0" * size)
        self.alloc_sizes[addr] = size
        return addr

    # -- stubs -------------------------------------------------------------
    def _setup_stubs(self) -> None:
        names = []
        for index, (offset, name) in enumerate(self.got_imports):
            stub = self.STUB + index * 0x10
            # `ret` at the stub entry.
            self.write(stub, struct.pack("<I", 0xD65F03C0))
            self.write(self.base + offset, struct.pack("<Q", stub))
            names.append(name)
        self.import_names = names
        self.uc.hook_add(UC_HOOK_CODE, self._import_hook,
                         begin=self.STUB, end=self.STUB + 0x10000)

        def read_cstr(addr: int, limit: int = 0x1000) -> str:
            out = bytearray()
            for pos in range(0, limit, 64):
                chunk = self.read(addr + pos, min(64, limit - pos))
                end = chunk.find(b"\0")
                if end >= 0:
                    out += chunk[:end]
                    break
                out += chunk
            return out.decode("utf-8", "replace")

        def svc(uc, intno, _user):
            if intno != 2:
                uc.emu_stop()
                return
            x8 = uc.reg_read(UC_ARM64_REG_X8)
            x0 = uc.reg_read(UC_ARM64_REG_X0)
            x1 = uc.reg_read(UC_ARM64_REG_X1)
            x2 = uc.reg_read(UC_ARM64_REG_X2)
            x4 = uc.reg_read(UC_ARM64_REG_X4)
            x5 = uc.reg_read(UC_ARM64_REG_X5)
            if x8 == 0xDE:  # mmap
                p = self.alloc_from((x1 + 0xFFF) & ~0xFFF, 0x1000)
                fd = x4 & 0xFFFFFFFFFFFFFFFF
                off = x5
                entry = self.fds.get(fd)
                if entry is not None and off == 0 and x1:
                    data = entry[0][:x1]
                    if data:
                        self.write(p, data)
                uc.reg_write(UC_ARM64_REG_X0, p)
            elif x8 == 0xE2 or x8 == 0xD7:  # mprotect / munmap
                uc.reg_write(UC_ARM64_REG_X0, 0)
            elif x8 == 0x38:  # openat
                path = read_cstr(x1)
                if self.verbose:
                    print(f"[core] openat {path!r}")
                data = self.vfs.get(path)
                if data is None:
                    uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
                else:
                    fd = self.next_fd
                    self.next_fd += 1
                    self.fds[fd] = (data, 0)
                    uc.reg_write(UC_ARM64_REG_X0, fd)
            elif x8 == 0x3F:  # read
                fd = x0 & 0xFFFFFFFFFFFFFFFF
                entry = self.fds.get(fd)
                if entry is None:
                    uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
                else:
                    data, pos = entry
                    chunk = data[pos:pos + x2]
                    if x1 and chunk:
                        self.write(x1, chunk)
                    self.fds[fd] = (data, pos + len(chunk))
                    uc.reg_write(UC_ARM64_REG_X0, len(chunk))
            elif x8 == 0x39:  # close
                self.fds.pop(x0 & 0xFFFFFFFFFFFFFFFF, None)
                uc.reg_write(UC_ARM64_REG_X0, 0)
            elif x8 == 0x50:  # fstat
                fd = x0 & 0xFFFFFFFFFFFFFFFF
                entry = self.fds.get(fd)
                if entry is None:
                    uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
                else:
                    st = bytearray(0x80)
                    struct.pack_into("<Q", st, 0x30, len(entry[0]))
                    if x1:
                        self.write(x1, bytes(st))
                    uc.reg_write(UC_ARM64_REG_X0, 0)
            elif x8 == 0x63:  # lseek (unused)
                uc.reg_write(UC_ARM64_REG_X0, 0)
            else:
                if self.verbose:
                    print(f"[core] unhandled svc {x8:#x}")
                uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFF)

        self.uc.hook_add(UC_HOOK_INTR, svc)

    def _import_hook(self, uc, address, _size, _user) -> None:
        index = (address - self.STUB) // 0x10
        if index < 0 or index >= len(self.import_names):
            return
        name = self.import_names[index]
        x0 = uc.reg_read(UC_ARM64_REG_X0)
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        ret = 0
        if name == "malloc":
            ret = self.alloc(x0 & 0xFFFFFFFF)
        elif name == "calloc":
            n = ((x0 & 0xFFFFFFFF) * (x1 & 0xFFFFFFFF)) & 0xFFFFFFFF
            ret = self.alloc(n, zero=True)
        elif name == "realloc":
            new_size = x1 & 0xFFFFFFFF
            new = self.alloc(new_size)
            old_size = self.alloc_sizes.get(x0)
            if old_size:
                old_data = self.read(x0, min(old_size, new_size))
                self.write(new, old_data)
            ret = new
        elif name == "free":
            ret = 0
        elif name == "getauxval":
            ret = 0
        elif name == "time":
            ret = 0x60000000
            if x0:
                self.write(x0, struct.pack("<Q", ret))
        elif name == "gmtime_r":
            ret = 0
        elif name in ("__android_log_print", "__android_log_write"):
            ret = 0
        elif name == "arc4random_buf":
            if x0 and x1:
                self.write(x0, b"\0" * min(x1, 0x1000))
            ret = 0
        elif name == "__system_property_get":
            if x1:
                self.write(x1, b"\0")
            ret = 0
        elif name.startswith("AAsset") or name in (
            "funopen", "setvbuf", "pthread_create", "pthread_detach",
            "pthread_atfork", "sigaction",
        ):
            ret = 0
        else:
            if self.verbose:
                print(f"[core] unhandled import {name}")
            ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    # -- fake JNIEnv -------------------------------------------------------
    def _setup_jni(self) -> None:
        self.write(self.ENV_PAGE, struct.pack("<Q", self.JNI_TABLE))
        for offset in range(0x30, 0x800, 8):
            self.write(self.JNI_TABLE + offset,
                       struct.pack("<Q", self.JNI_STUB + offset))
            self.write(self.JNI_STUB + offset, struct.pack("<I", 0xD65F03C0))
        self.uc.hook_add(UC_HOOK_CODE, self._jni_hook,
                         begin=self.JNI_STUB, end=self.JNI_STUB + 0x800)

    @property
    def env(self) -> int:
        return self.ENV_PAGE

    def _jni_hook(self, uc, address, _size, _user) -> None:
        offset = address - self.JNI_STUB
        x1 = uc.reg_read(UC_ARM64_REG_X1)
        x2 = uc.reg_read(UC_ARM64_REG_X2)
        x3 = uc.reg_read(UC_ARM64_REG_X3)
        x4 = uc.reg_read(UC_ARM64_REG_X4)
        ret = 0
        if offset == 0x580:  # NewByteArray(env, length)
            handle = self.next_handle
            self.next_handle += 1
            self.jni_arrays[handle] = bytearray(x1 & 0xFFFFFFFF)
            ret = handle
        elif offset == 0x680:  # SetByteArrayRegion(env, array, start, len, buf)
            handle = x1
            start = x2 & 0xFFFFFFFF
            length = x3 & 0xFFFFFFFF
            if handle in self.jni_arrays and x4 and length:
                data = self.read(x4, length)
                arr = self.jni_arrays[handle]
                if start + length > len(arr):
                    arr.extend(b"\0" * (start + length - len(arr)))
                arr[start:start + length] = data
            ret = 0
        elif offset == 0x600:  # GetByteArrayRegion(env, array, start, len, buf)
            handle = x1
            start = x2 & 0xFFFFFFFF
            length = x3 & 0xFFFFFFFF
            if handle in self.jni_arrays and x4 and length:
                arr = self.jni_arrays[handle]
                self.write(x4, bytes(arr[start:start + length]))
            ret = 0
        elif offset == 0x538:  # NewStringUTF(env, utf)
            data = b""
            if x1:
                pos = 0
                while pos < 0x100000:
                    chunk = self.read(x1 + pos, min(256, 0x100000 - pos))
                    end = chunk.find(b"\0")
                    if end >= 0:
                        data += chunk[:end]
                        break
                    data += chunk
                    pos += len(chunk)
            self.captured_strings.append(data)
            ret = self.next_handle
            self.next_handle += 1
        elif offset == 0x720:  # ExceptionCheck
            ret = 0
        elif offset == 0x78:  # ExceptionOccurred
            ret = 0
        elif offset in (0x390, 0x398, 0x3A0):  # CallStaticObjectMethod*
            ret = 0x2001
        elif offset in (0x110, 0x118, 0x120):  # CallObjectMethod*
            ret = 0x2002
        elif offset in (0x188, 0x190, 0x198):  # CallIntMethod*
            ret = self.current_hash & 0xFFFFFFFF
        elif offset in (0x30,):  # FindClass
            ret = 0x2003
        elif offset in (0x6B8,):  # RegisterNatives
            ret = 0
        else:
            ret = 0
        uc.reg_write(UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

    # -- calling -----------------------------------------------------------
    def call(self, offset_or_addr: int, args: list[int],
             count: int = 200_000_000, lr: int | None = None,
             stop_lr: bool = False) -> int:
        addr = offset_or_addr
        if addr < self.base:
            addr = self.base + offset_or_addr
        uc = self.uc
        regs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2,
                UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5,
                UC_ARM64_REG_X6, UC_ARM64_REG_X7]
        for index, reg in enumerate(regs):
            uc.reg_write(reg, (args[index] if index < len(args) else 0)
                         & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_SP, self.STACK + self.STACK_SIZE - 0x2000)
        stop_hook = None
        if lr is not None and stop_lr:
            def stop_at_lr(uc_, _address, _size, _user):
                uc_.emu_stop()

            stop_hook = uc.hook_add(UC_HOOK_CODE, stop_at_lr,
                                    begin=lr, end=lr)
        uc.reg_write(UC_ARM64_REG_LR,
                     self.SENTINEL if lr is None else lr)
        try:
            uc.emu_start(addr, self.SENTINEL, count=count)
        except UcError as exc:
            raise RuntimeError(
                f"core emulation failed at {uc.reg_read(UC_ARM64_REG_PC):#x}: {exc}"
            ) from exc
        finally:
            if stop_hook is not None:
                uc.hook_del(stop_hook)
        return uc.reg_read(UC_ARM64_REG_X0)

    def call_entry(self, args: list[int]) -> int:
        return self.call(self.entry_offset, args)


# ---------------------------------------------------------------------------
# Standard crypto helpers used by the PRK ladder

def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = _hmac(prk, prev + info + bytes([counter]))
        out += prev
        counter += 1
        if counter > 255:
            raise ValueError("HKDF output too long")
    return bytes(out[:length])


CORE_MIX_INFO = struct.pack("<Q", 0x07FFCFC433E03432)


def mix_prk(prk: bytes, data: bytes) -> bytes:
    """FUN_115c24: HKDF(prk, info=0x07ffcfc433e03432) then HMAC(data)."""
    temp = hkdf_expand(prk, CORE_MIX_INFO, 0x20)
    return _hmac(temp, data)


def keyed_hash(core: InnerCore, data32: bytes, key: bytes,
               out_len: int = 0x28, fn_off: int | None = None) -> bytes:
    """FUN_115efc: the core's custom keyed-hash wrapper."""
    if fn_off is None:
        raise ValueError("keyed_hash requires the core function offset")
    msg_buf = core.alloc(len(data32))
    key_buf = core.alloc(len(key))
    out_buf = core.alloc(out_len + 0x20, zero=True)
    core.write(msg_buf, data32)
    core.write(key_buf, key)
    core.call(fn_off, [msg_buf, key_buf, len(key), out_buf, out_len], count=80_000_000)
    return core.read(out_buf, out_len)
