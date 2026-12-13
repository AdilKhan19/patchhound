import hashlib
import re
import pefile
from capstone import (
    Cs,
    CS_ARCH_X86,
    CS_ARCH_ARM64,
    CS_MODE_64,
    CS_MODE_32,
    CS_MODE_ARM,
)

# Common function prologues across modern compilers (GCC, Clang, MSVC)
X64_PROLOGUES = [
    b"\xf3\x0f\x1e\xfa\x55\x48\x89\xe5",  # endbr64; push rbp; mov rbp, rsp (modern Linux GCC)
    b"\x55\x48\x89\xe5",                  # push rbp; mov rbp, rsp (standard x86_64)
    b"\x48\x83\xec",                      # sub rsp, imm8 (optimized -O2 / Windows x64 leaf/frame)
    b"\x48\x81\xec",                      # sub rsp, imm32 (large stack frame)
]

def _find_x64_prologues(text_bytes: bytes) -> list[tuple[int, str]]:
    """Scans executable bytes for multiple x86_64 function prologues."""
    offsets = set()
    for pat in X64_PROLOGUES:
        idx = 0
        while True:
            pos = text_bytes.find(pat, idx)
            if pos == -1:
                break
            # Avoid double-counting if push rbp immediately follows endbr64
            if pat == b"\x55\x48\x89\xe5" and pos >= 4 and text_bytes[pos - 4 : pos] == b"\xf3\x0f\x1e\xfa":
                idx = pos + 4
                continue
            offsets.add(pos)
            idx = pos + len(pat)

    return [(off, f"sub_{off:x}") for off in sorted(offsets)]

def _find_arm64_prologues(text_bytes: bytes) -> list[tuple[int, str]]:
    """Scans 4-byte aligned ARM64 instructions for standard STP x29, x30 frame setup."""
    prologues = []
    # ARM64 instructions are fixed 4-byte little-endian words; 0xfd 0x7b ... 0xa9 = stp x29, x30, [sp, #-N]!
    for off in range(0, len(text_bytes) - 4, 4):
        word = text_bytes[off : off + 4]
        if word[0] == 0xFD and word[1] == 0x7B and word[3] == 0xA9:
            prologues.append((off, f"sub_{off:x}"))
    return prologues

def extract_functions(binary_path: str) -> list[dict]:
    """
    Parses Windows PE or Linux ELF binaries (x86, x86_64, ARM64), disassembles
    functions with Capstone, and computes address-normalized logic hashes.
    """
    with open(binary_path, "rb") as f:
        magic = f.read(4)

    if magic[:2] == b"MZ":
        return _extract_pe_functions(binary_path)
    elif magic == b"\x7fELF":
        return _extract_elf_functions(binary_path)
    else:
        raise ValueError(f"Unsupported binary format in {binary_path} (expected PE or ELF)")

def _disassemble_segments(
    text_bytes: bytes,
    base_va: int,
    symbols: list[tuple[int, str]],
    arch: str = "x86_64",
) -> list[dict]:
    symbols.sort(key=lambda x: x[0])
    unique_symbols = []
    seen = set()
    for off, name in symbols:
        if off not in seen:
            seen.add(off)
            unique_symbols.append((off, name))

    if arch == "arm64":
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    elif arch == "x86":
        md = Cs(CS_ARCH_X86, CS_MODE_32)
    else:
        md = Cs(CS_ARCH_X86, CS_MODE_64)

    results = []
    for idx, (start_off, name) in enumerate(unique_symbols):
        end_off = unique_symbols[idx + 1][0] if idx + 1 < len(unique_symbols) else len(text_bytes)
        func_bytes = text_bytes[start_off:end_off]
        if len(func_bytes) < 8:
            continue

        va_start = base_va + start_off
        asm_lines = []
        norm_lines = []
        mnemonics = []

        for insn in md.disasm(func_bytes, va_start):
            asm_lines.append(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".strip())
            norm_op = re.sub(r"0x[0-9a-fA-F]+", "ADDR", insn.op_str)
            norm_lines.append(f"{insn.mnemonic} {norm_op}".strip())
            mnemonics.append(insn.mnemonic)

        if not asm_lines:
            continue

        logic_hash = hashlib.sha256("\n".join(norm_lines).encode()).hexdigest()
        results.append({
            "name": name,
            "address": hex(va_start),
            "size": len(func_bytes),
            "hash": logic_hash,
            "mnemonics": mnemonics,
            "asm": "\n".join(asm_lines),
        })

    return results

def _extract_pe_functions(binary_path: str) -> list[dict]:
    pe = pefile.PE(binary_path)
    machine = pe.FILE_HEADER.Machine
    if machine == 0xAA64:
        arch = "arm64"
    elif machine == 0x8664:
        arch = "x86_64"
    else:
        arch = "x86"

    image_base = pe.OPTIONAL_HEADER.ImageBase
    text_section = next((s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None)
    if not text_section:
        raise ValueError(f"No .text section found in {binary_path}")

    text_rva = text_section.VirtualAddress
    text_size = text_section.Misc_VirtualSize
    text_bytes = text_section.get_data()[:text_size]
    symbols = _find_arm64_prologues(text_bytes) if arch == "arm64" else _find_x64_prologues(text_bytes)

    return _disassemble_segments(text_bytes, image_base + text_rva, symbols, arch=arch)

def _extract_elf_functions(binary_path: str) -> list[dict]:
    with open(binary_path, "rb") as f:
        data = f.read()
    # ELF e_machine at offset 18 (little-endian uint16): 0xB7 = AArch64 (ARM64), 0x3E = x86_64
    e_machine = int.from_bytes(data[18:20], "little")
    if e_machine == 0xB7:
        arch = "arm64"
    elif data[4] == 2:
        arch = "x86_64"
    else:
        arch = "x86"

    symbols = _find_arm64_prologues(data) if arch == "arm64" else _find_x64_prologues(data)
    return _disassemble_segments(data, 0x0, symbols, arch=arch)
