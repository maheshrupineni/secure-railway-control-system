#!/usr/bin/env python3
"""Minimal deterministic ELF32 ARM Thumb-2 static linker for bare-metal Cortex-M.

Supports linking ELF32 relocatable objects emitted by Clang (--target=arm-none-eabi
-mcpu=cortex-m4/-mcpu=cortex-m7 -mthumb -ffreestanding -nostdlib) into an executable
ELF32 (ET_EXEC) with PT_LOAD segments suitable for Renode `sysbus LoadELF` and
arm/binutils `readelf`/`objcopy`.
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ELF constants
EI_MAG = b"\x7fELF"
ELFCLASS32 = 1
ELFDATA2LSB = 1
EV_CURRENT = 1
ET_REL = 1
ET_EXEC = 2
EM_ARM = 40
EF_ARM_EABI_VER5 = 0x05000000
EF_ARM_ABI_FLOAT_SOFT = 0x00000200

SHT_NULL = 0
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_NOBITS = 8
SHT_REL = 9

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4

PT_LOAD = 1
PF_X = 0x1
PF_W = 0x2
PF_R = 0x4

STB_LOCAL = 0
STB_GLOBAL = 1
STB_WEAK = 2

STT_NOTYPE = 0
STT_OBJECT = 1
STT_FUNC = 2
STT_SECTION = 3

SHN_UNDEF = 0
SHN_ABS = 0xFFF1
SHN_COMMON = 0xFFF2

# ARM ELF relocation types
R_ARM_NONE = 0
R_ARM_ABS32 = 2
R_ARM_REL32 = 3
R_ARM_THM_CALL = 10
R_ARM_THM_JUMP24 = 30
R_ARM_V4BX = 40
R_ARM_PREL31 = 42
R_ARM_THM_MOVW_ABS_NC = 47
R_ARM_THM_MOVT_ABS = 48
R_ARM_THM_JUMP11 = 102
R_ARM_THM_JUMP8 = 103


def align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def sign_extend(val: int, bits: int) -> int:
    mask = 1 << (bits - 1)
    return (val ^ mask) - mask


def get_cstr(buf: bytes, off: int) -> str:
    end = buf.find(b"\x00", off)
    if end == -1:
        return buf[off:].decode("ascii", errors="replace")
    return buf[off:end].decode("ascii", errors="replace")


@dataclass
class InputSection:
    obj_idx: int
    sec_idx: int
    name: str
    sh_type: int
    sh_flags: int
    sh_align: int
    data: bytearray
    size: int
    relocs: List[Tuple[int, int, int]] = field(default_factory=list)  # (off, sym_idx, r_type)
    out_bucket: str = ""
    vaddr: int = 0
    lma: int = 0


@dataclass
class InputSymbol:
    obj_idx: int
    name: str
    value: int
    size: int
    bind: int
    sym_type: int
    shndx: int


@dataclass
class ObjectFile:
    path: str
    sections: List[InputSection]
    symbols: List[InputSymbol]


def parse_object(obj_idx: int, path: str) -> ObjectFile:
    with open(path, "rb") as f:
        raw = f.read()

    if raw[:4] != EI_MAG or raw[4] != ELFCLASS32 or raw[5] != ELFDATA2LSB:
        raise ValueError(f"{path}: expected 32-bit little-endian ELF")

    (
        e_type,
        e_machine,
        _e_version,
        _e_entry,
        _e_phoff,
        e_shoff,
        _e_flags,
        _e_ehsize,
        _e_phentsize,
        _e_phnum,
        e_shentsize,
        e_shnum,
        e_shstrndx,
    ) = struct.unpack_from("<HHIIIIIHHHHHH", raw, 16)

    if e_type != ET_REL or e_machine != EM_ARM:
        raise ValueError(f"{path}: expected ET_REL EM_ARM object")

    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh = struct.unpack_from("<IIIIIIIIII", raw, off)
        shdrs.append(sh)

    shstr_off = shdrs[e_shstrndx][4]
    shstr_size = shdrs[e_shstrndx][5]
    shstrtab = raw[shstr_off : shstr_off + shstr_size]

    sections: List[InputSection] = []
    symtab_sec = None
    strtab_data = b""

    for i, sh in enumerate(shdrs):
        sh_name, sh_type, sh_flags, _sh_addr, sh_offset, sh_size, sh_link, _sh_info, sh_addralign, sh_entsize = sh
        name = get_cstr(shstrtab, sh_name)
        if sh_type == SHT_NOBITS:
            sec_data = bytearray(sh_size)
        elif sh_type != SHT_NULL:
            sec_data = bytearray(raw[sh_offset : sh_offset + sh_size])
        else:
            sec_data = bytearray()

        sec = InputSection(
            obj_idx=obj_idx,
            sec_idx=i,
            name=name,
            sh_type=sh_type,
            sh_flags=sh_flags,
            sh_align=max(1, sh_addralign),
            data=sec_data,
            size=sh_size,
        )
        sections.append(sec)
        if sh_type == SHT_SYMTAB:
            symtab_sec = (i, sh_link, sh_entsize, sec_data)

    # Parse relocations
    for i, sh in enumerate(shdrs):
        _sh_name, sh_type, _sh_flags, _sh_addr, sh_offset, sh_size, _sh_link, sh_info, _sh_addralign, sh_entsize = sh
        if sh_type == SHT_REL:
            target_sec = sections[sh_info]
            count = sh_size // (sh_entsize or 8)
            for r_i in range(count):
                r_off, r_info = struct.unpack_from("<II", raw, sh_offset + r_i * 8)
                r_sym = r_info >> 8
                r_type = r_info & 0xFF
                target_sec.relocs.append((r_off, r_sym, r_type))

    symbols: List[InputSymbol] = []
    if symtab_sec is not None:
        _st_idx, str_idx, entsize, sym_raw = symtab_sec
        strtab_data = bytes(sections[str_idx].data)
        entsize = entsize or 16
        count = len(sym_raw) // entsize
        for i in range(count):
            st_name, st_value, st_size, st_info, _st_other, st_shndx = struct.unpack_from(
                "<IIIBBH", sym_raw, i * entsize
            )
            name = get_cstr(strtab_data, st_name)
            bind = st_info >> 4
            sym_type = st_info & 0xF
            symbols.append(
                InputSymbol(
                    obj_idx=obj_idx,
                    name=name,
                    value=st_value,
                    size=st_size,
                    bind=bind,
                    sym_type=sym_type,
                    shndx=st_shndx,
                )
            )

    return ObjectFile(path=path, sections=sections, symbols=symbols)


def classify_bucket(sec: InputSection) -> Optional[str]:
    if not (sec.sh_flags & SHF_ALLOC):
        return None
    if sec.name == ".isr_vector":
        return "isr_vector"
    if sec.sh_type == SHT_NOBITS or sec.name.startswith(".bss"):
        return "bss"
    if sec.sh_flags & SHF_EXECINSTR or sec.name.startswith(".text"):
        return "text"
    if sec.sh_flags & SHF_WRITE or sec.name.startswith(".data"):
        return "data"
    return "rodata"


def link_elf(
    inputs: List[str],
    output: str,
    flash_origin: int,
    flash_size: int,
    ram_origin: int,
    ram_size: int,
    entry_symbol: str = "Reset_Handler",
) -> None:
    objs = [parse_object(idx, p) for idx, p in enumerate(inputs)]

    buckets: Dict[str, List[InputSection]] = {
        "isr_vector": [],
        "text": [],
        "rodata": [],
        "data": [],
        "bss": [],
    }

    for obj in objs:
        for sec in obj.sections:
            b = classify_bucket(sec)
            if b is not None and sec.size > 0:
                sec.out_bucket = b
                buckets[b].append(sec)

    # Handle COMMON symbols by allocating synthetic .bss sections
    common_syms: Dict[str, Tuple[int, int, int]] = {}  # name -> (size, align, obj_idx)
    for obj_idx, obj in enumerate(objs):
        for sym in obj.symbols:
            if sym.shndx == SHN_COMMON and sym.name:
                prev = common_syms.get(sym.name)
                if prev is None or sym.size > prev[0]:
                    common_syms[sym.name] = (sym.size, max(4, sym.value), obj_idx)

    # Layout Flash: isr_vector, text, rodata, then data LMA
    cursor_flash = flash_origin
    bucket_bounds: Dict[str, Tuple[int, int]] = {}

    for bname in ("isr_vector", "text", "rodata"):
        start = align_up(cursor_flash, 4)
        cursor_flash = start
        for sec in buckets[bname]:
            cursor_flash = align_up(cursor_flash, sec.sh_align)
            sec.vaddr = cursor_flash
            sec.lma = cursor_flash
            cursor_flash += sec.size
        end = cursor_flash
        bucket_bounds[bname] = (start, end)

    cursor_flash = align_up(cursor_flash, 4)
    sidata = cursor_flash

    # Layout RAM: data VMA, then bss VMA
    cursor_ram = ram_origin
    sdata = align_up(cursor_ram, 4)
    cursor_ram = sdata
    for sec in buckets["data"]:
        cursor_ram = align_up(cursor_ram, sec.sh_align)
        cursor_ram_lma = align_up(cursor_flash, sec.sh_align)
        sec.vaddr = cursor_ram
        sec.lma = cursor_ram_lma
        cursor_ram += sec.size
        cursor_flash = cursor_ram_lma + sec.size
    edata = align_up(cursor_ram, 4)
    cursor_ram = edata

    sbss = cursor_ram
    for sec in buckets["bss"]:
        cursor_ram = align_up(cursor_ram, sec.sh_align)
        sec.vaddr = cursor_ram
        sec.lma = cursor_ram
        cursor_ram += sec.size

    common_addrs: Dict[str, int] = {}
    for cname, (csize, calign, _o) in sorted(common_syms.items()):
        cursor_ram = align_up(cursor_ram, calign)
        common_addrs[cname] = cursor_ram
        cursor_ram += csize

    ebss = align_up(cursor_ram, 4)

    if cursor_flash - flash_origin > flash_size:
        raise RuntimeError(
            f"Flash overflow: used {cursor_flash - flash_origin} bytes > {flash_size}"
        )
    if ebss - ram_origin > ram_size:
        raise RuntimeError(
            f"RAM overflow: used {ebss - ram_origin} bytes > {ram_size}"
        )

    # Build global symbol table
    estack = ram_origin + ram_size
    linker_syms: Dict[str, int] = {
        "_estack": estack,
        "_sflash": flash_origin,
        "_eflash": cursor_flash,
        "_stext": bucket_bounds["text"][0],
        "_etext": bucket_bounds["text"][1],
        "_sidata": sidata,
        "_sdata": sdata,
        "_edata": edata,
        "_sbss": sbss,
        "_ebss": ebss,
        "_sram": ram_origin,
        "_eram": ram_origin + ram_size,
    }

    global_syms: Dict[str, Tuple[int, int, int]] = {}  # name -> (addr, bind, sym_type)
    for name, addr in linker_syms.items():
        global_syms[name] = (addr, STB_GLOBAL, STT_NOTYPE)

    for obj_idx, obj in enumerate(objs):
        for sym in obj.symbols:
            if sym.bind not in (STB_GLOBAL, STB_WEAK) or not sym.name:
                continue
            if sym.shndx == SHN_UNDEF:
                continue
            if sym.shndx == SHN_ABS:
                addr = sym.value
            elif sym.shndx == SHN_COMMON:
                addr = common_addrs[sym.name]
            elif sym.shndx < len(obj.sections):
                sec = obj.sections[sym.shndx]
                addr = sec.vaddr + sym.value
            else:
                continue

            existing = global_syms.get(sym.name)
            if existing is None or (existing[1] == STB_WEAK and sym.bind == STB_GLOBAL):
                global_syms[sym.name] = (addr, sym.bind, sym.sym_type)
            elif existing[1] == STB_GLOBAL and sym.bind == STB_GLOBAL:
                raise RuntimeError(f"Duplicate global symbol: {sym.name}")

    def resolve_sym(obj_idx: int, sym_idx: int) -> Tuple[int, int, str]:
        sym = objs[obj_idx].symbols[sym_idx]
        if sym.bind == STB_WEAK and sym.name in global_syms:
            addr, _b, stype = global_syms[sym.name]
            return addr, stype, sym.name
        if sym.shndx == SHN_UNDEF:
            if sym.name in global_syms:
                addr, _b, stype = global_syms[sym.name]
                return addr, stype, sym.name
            if sym.bind == STB_WEAK:
                return 0, STT_NOTYPE, sym.name
            raise RuntimeError(f"Undefined symbol '{sym.name}' referenced in {objs[obj_idx].path}")
        if sym.shndx == SHN_ABS:
            return sym.value, sym.sym_type, sym.name
        if sym.shndx == SHN_COMMON:
            return common_addrs[sym.name], sym.sym_type, sym.name
        sec = objs[obj_idx].sections[sym.shndx]
        return sec.vaddr + sym.value, sym.sym_type, sym.name

    # Apply relocations
    for bname in ("isr_vector", "text", "rodata", "data"):
        for sec in buckets[bname]:
            for r_off, r_sym, r_type in sec.relocs:
                P = sec.vaddr + r_off
                S, _stype, sname = resolve_sym(sec.obj_idx, r_sym)

                if r_type in (R_ARM_NONE, R_ARM_V4BX):
                    continue
                elif r_type == R_ARM_ABS32:
                    A = struct.unpack_from("<i", sec.data, r_off)[0]
                    struct.pack_into("<I", sec.data, r_off, (S + A) & 0xFFFFFFFF)
                elif r_type == R_ARM_REL32:
                    A = struct.unpack_from("<i", sec.data, r_off)[0]
                    struct.pack_into("<I", sec.data, r_off, (S + A - P) & 0xFFFFFFFF)
                elif r_type == R_ARM_PREL31:
                    word = struct.unpack_from("<I", sec.data, r_off)[0]
                    A = sign_extend(word & 0x7FFFFFFF, 31)
                    val = (S + A - P) & 0x7FFFFFFF
                    struct.pack_into("<I", sec.data, r_off, (word & 0x80000000) | val)
                elif r_type in (R_ARM_THM_CALL, R_ARM_THM_JUMP24):
                    hw1, hw2 = struct.unpack_from("<HH", sec.data, r_off)
                    s_bit = (hw1 >> 10) & 1
                    j1 = (hw2 >> 13) & 1
                    j2 = (hw2 >> 11) & 1
                    i1 = (~(j1 ^ s_bit)) & 1
                    i2 = (~(j2 ^ s_bit)) & 1
                    imm10 = hw1 & 0x3FF
                    imm11 = hw2 & 0x7FF
                    raw_add = (s_bit << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1)
                    A = sign_extend(raw_add, 25)
                    # Clear Thumb bit 0 of target for PC-relative Thumb branch offset
                    target = S & ~1
                    offset = (target + A) - P
                    if offset < -(1 << 24) or offset >= (1 << 24):
                        raise RuntimeError(f"Branch out of range to {sname}: {offset}")
                    ns = (offset >> 24) & 1
                    ni1 = (offset >> 23) & 1
                    ni2 = (offset >> 22) & 1
                    nj1 = (~ni1 ^ ns) & 1
                    nj2 = (~ni2 ^ ns) & 1
                    nimm10 = (offset >> 12) & 0x3FF
                    nimm11 = (offset >> 1) & 0x7FF
                    nhw1 = (hw1 & 0xF800) | (ns << 10) | nimm10
                    nhw2 = (hw2 & 0xD000) | (nj1 << 13) | (nj2 << 11) | nimm11
                    struct.pack_into("<HH", sec.data, r_off, nhw1, nhw2)
                elif r_type in (R_ARM_THM_MOVW_ABS_NC, R_ARM_THM_MOVT_ABS):
                    hw1, hw2 = struct.unpack_from("<HH", sec.data, r_off)
                    imm4 = hw1 & 0xF
                    i_bit = (hw1 >> 10) & 1
                    imm3 = (hw2 >> 12) & 0x7
                    imm8 = hw2 & 0xFF
                    A = sign_extend((imm4 << 12) | (i_bit << 11) | (imm3 << 8) | imm8, 16)
                    val = S + A
                    imm16 = ((val >> 16) & 0xFFFF) if r_type == R_ARM_THM_MOVT_ABS else (val & 0xFFFF)
                    nhw1 = (hw1 & 0xFBF0) | (((imm16 >> 11) & 1) << 10) | ((imm16 >> 12) & 0xF)
                    nhw2 = (hw2 & 0x8F00) | (((imm16 >> 8) & 0x7) << 12) | (imm16 & 0xFF)
                    struct.pack_into("<HH", sec.data, r_off, nhw1, nhw2)
                elif r_type == R_ARM_THM_JUMP11:
                    hw = struct.unpack_from("<H", sec.data, r_off)[0]
                    A = sign_extend((hw & 0x7FF) << 1, 12)
                    offset = ((S & ~1) + A) - P
                    struct.pack_into("<H", sec.data, r_off, (hw & 0xF800) | ((offset >> 1) & 0x7FF))
                elif r_type == R_ARM_THM_JUMP8:
                    hw = struct.unpack_from("<H", sec.data, r_off)[0]
                    A = sign_extend((hw & 0xFF) << 1, 9)
                    offset = ((S & ~1) + A) - P
                    struct.pack_into("<H", sec.data, r_off, (hw & 0xFF00) | ((offset >> 1) & 0xFF))
                else:
                    raise RuntimeError(f"Unsupported ARM relocation type {r_type} for {sname}")

    # Assemble Flash binary image
    flash_image = bytearray(cursor_flash - flash_origin)
    for bname in ("isr_vector", "text", "rodata", "data"):
        for sec in buckets[bname]:
            off = sec.lma - flash_origin
            flash_image[off : off + sec.size] = sec.data

    if entry_symbol not in global_syms:
        raise RuntimeError(f"Entry symbol '{entry_symbol}' not found")
    e_entry = global_syms[entry_symbol][0]

    # Build minimal ELF32 ET_EXEC with 2 PT_LOAD headers (Flash RX+W, RAM RW NOBITS)
    # Plus section headers (.text, .data, .bss, .symtab, .strtab, .shstrtab) for readelf/objcopy
    ehdr_size = 52
    phent_size = 32
    phnum = 2 if ebss > ram_origin else 1
    flash_file_off = align_up(ehdr_size + phnum * phent_size, 16)

    # Build .strtab and .symtab
    strtab = bytearray(b"\x00")
    sym_entries = [b"\x00" * 16]  # STN_UNDEF
    for sname, (saddr, sbind, stype) in sorted(global_syms.items()):
        name_off = len(strtab)
        strtab.extend(sname.encode("ascii") + b"\x00")
        info = (sbind << 4) | (stype & 0xF)
        shndx = SHN_ABS if sname in linker_syms else 1
        sym_entries.append(struct.pack("<IIIBBH", name_off, saddr, 0, info, 0, shndx))
    symtab_bytes = b"".join(sym_entries)

    shstrtab = bytearray(b"\x00")

    def add_shname(n: str) -> int:
        o = len(shstrtab)
        shstrtab.extend(n.encode("ascii") + b"\x00")
        return o

    sh_text_name = add_shname(".text")
    sh_bss_name = add_shname(".bss")
    sh_symtab_name = add_shname(".symtab")
    sh_strtab_name = add_shname(".strtab")
    sh_shstrtab_name = add_shname(".shstrtab")

    symtab_off = flash_file_off + len(flash_image)
    strtab_off = symtab_off + len(symtab_bytes)
    shstrtab_off = strtab_off + len(strtab)
    shoff = align_up(shstrtab_off + len(shstrtab), 4)

    shdrs = [
        struct.pack("<IIIIIIIIII", 0, SHT_NULL, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack(
            "<IIIIIIIIII",
            sh_text_name,
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            flash_origin,
            flash_file_off,
            len(flash_image),
            0,
            0,
            4,
            0,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_bss_name,
            SHT_NOBITS,
            SHF_ALLOC | SHF_WRITE,
            ram_origin,
            flash_file_off + len(flash_image),
            max(0, ebss - ram_origin),
            0,
            0,
            4,
            0,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_symtab_name,
            SHT_SYMTAB,
            0,
            0,
            symtab_off,
            len(symtab_bytes),
            4,  # link -> .strtab
            1,  # first global
            4,
            16,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_strtab_name,
            SHT_STRTAB,
            0,
            0,
            strtab_off,
            len(strtab),
            0,
            0,
            1,
            0,
        ),
        struct.pack(
            "<IIIIIIIIII",
            sh_shstrtab_name,
            SHT_STRTAB,
            0,
            0,
            shstrtab_off,
            len(shstrtab),
            0,
            0,
            1,
            0,
        ),
    ]

    phdrs = [
        struct.pack(
            "<IIIIIIII",
            PT_LOAD,
            flash_file_off,
            flash_origin,
            flash_origin,
            len(flash_image),
            len(flash_image),
            PF_R | PF_X,
            4,
        )
    ]
    if phnum == 2:
        phdrs.append(
            struct.pack(
                "<IIIIIIII",
                PT_LOAD,
                flash_file_off + len(flash_image),
                ram_origin,
                ram_origin,
                0,
                ebss - ram_origin,
                PF_R | PF_W,
                4,
            )
        )

    e_ident = (
        EI_MAG
        + bytes([ELFCLASS32, ELFDATA2LSB, EV_CURRENT, 0, 0])
        + b"\x00" * 7
    )
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        ET_EXEC,
        EM_ARM,
        EV_CURRENT,
        e_entry,
        ehdr_size,
        shoff,
        EF_ARM_EABI_VER5 | EF_ARM_ABI_FLOAT_SOFT,
        ehdr_size,
        phent_size,
        phnum,
        40,
        len(shdrs),
        5,  # .shstrtab
    )

    os.makedirs(os.path.dirname(os.path.abspath(output)), exist_ok=True)
    with open(output, "wb") as f:
        f.write(ehdr)
        for p in phdrs:
            f.write(p)
        pad1 = flash_file_off - f.tell()
        if pad1 > 0:
            f.write(b"\x00" * pad1)
        f.write(flash_image)
        f.write(symtab_bytes)
        f.write(strtab)
        f.write(shstrtab)
        pad2 = shoff - f.tell()
        if pad2 > 0:
            f.write(b"\x00" * pad2)
        for s in shdrs:
            f.write(s)


def main() -> int:
    ap = argparse.ArgumentParser(description="Minimal ARM Thumb-2 ELF32 static linker")
    ap.add_argument("-o", "--output", required=True, help="Output ELF path")
    ap.add_argument("--flash-origin", type=lambda x: int(x, 0), default=0x08000000)
    ap.add_argument("--flash-size", type=lambda x: int(x, 0), default=0x200000)
    ap.add_argument("--ram-origin", type=lambda x: int(x, 0), default=0x20000000)
    ap.add_argument("--ram-size", type=lambda x: int(x, 0), default=0x40000)
    ap.add_argument("--entry", default="Reset_Handler")
    ap.add_argument("inputs", nargs="+", help="Input .o files")
    args = ap.parse_args()

    link_elf(
        inputs=args.inputs,
        output=args.output,
        flash_origin=args.flash_origin,
        flash_size=args.flash_size,
        ram_origin=args.ram_origin,
        ram_size=args.ram_size,
        entry_symbol=args.entry,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
