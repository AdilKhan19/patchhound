import hashlib
import re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32

def _find_prologue_offsets(text_bytes: bytes) -> list[tuple[int, str]]:
    """
    Scans for standard x86_64 function prologues (push rbp; mov rbp, rsp -> 55 48 89 e5)
    to recover function boundaries in stripped binaries.
    """
    prologues = []
    pattern = b"\x55\x48\x89\xe5"
    idx = 0
    while True:
        pos = text_bytes.find(pattern, idx)
        if pos == -1:
            break
        prologues.append((pos, f"sub_{pos:x}"))
        idx = pos + 4
    return prologues

def extract_functions(binary_path: str) -> list[dict]:
    """
    Parses a binary executable (Windows PE or Linux ELF), disassembles functions
    with Capstone, and computes address-normalized logic hashes + mnemonic signatures.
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
    is_64: bool = True,
) -> list[dict]:
    symbols.sort(key=lambda x: x[0])
    unique_symbols = []
    seen = set()
    for off, name in symbols:
        if off not in seen:
            seen.add(off)
            unique_symbols.append((off, name))

    md = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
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
    is_64 = pe.FILE_HEADER.Machine == 0x8664
    image_base = pe.OPTIONAL_HEADER.ImageBase

    text_section = next(
        (s for s in pe.sections if s.Name.rstrip(b"\x00") == b".text"), None
    )
    if not text_section:
        raise ValueError(f"No .text section found in {binary_path}")

    text_rva = text_section.VirtualAddress
    text_size = text_section.Misc_VirtualSize
    text_bytes = text_section.get_data()[:text_size]
    symbols = _find_prologue_offsets(text_bytes)

    return _disassemble_segments(text_bytes, image_base + text_rva, symbols, is_64=is_64)

def _extract_elf_functions(binary_path: str) -> list[dict]:
    """Lightweight native ELF .text extractor without extra dependencies."""
    with open(binary_path, "rb") as f:
        data = f.read()
    is_64 = data[4] == 2
    symbols = _find_prologue_offsets(data)
    return _disassemble_segments(data, 0x0, symbols, is_64=is_64)
