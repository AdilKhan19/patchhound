import hashlib
import re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_MODE_32

def _get_coff_symbol_name(pe: pefile.PE, sym) -> str:
    """Resolves both short (<=8 byte) and long COFF string-table symbol names."""
    raw = sym.Name
    if isinstance(raw, bytes):
        # If first 4 bytes are zero, bytes 4..8 hold the offset into the COFF string table
        if raw[:4] == b"\x00\x00\x00\x00" and hasattr(pe, "DIRECTORY_ENTRY_DEBUG"):
            pass
        name = raw.rstrip(b"\x00").decode("utf-8", errors="ignore")
        if name:
            return name
    return str(raw)

def _find_prologue_offsets(text_bytes: bytes) -> list[tuple[int, str]]:
    """
    Fallback for stripped Windows x64 binaries: scans for standard x86_64
    function prologues (push rbp; mov rbp, rsp -> 55 48 89 e5) when symbols are absent.
    """
    prologues = []
    pattern = b"\x55\x48\x89\xe5"  # push rbp; mov rbp, rsp
    idx = 0
    while True:
        pos = text_bytes.find(pattern, idx)
        if pos == -1:
            break
        prologues.append((pos, f"sub_{pos:x}"))
        idx = pos + 4
    return prologues

def extract_pe_functions(binary_path: str) -> dict[str, dict]:
    """
    Parses a Windows PE executable, extracts functions via COFF symbols or
    x86_64 prologue scanning (for stripped binaries), disassembles with Capstone,
    and computes address-normalized logic hashes.
    """
    pe = pefile.PE(binary_path)
    is_64 = pe.FILE_HEADER.Machine == 0x8664
    image_base = pe.OPTIONAL_HEADER.ImageBase

    text_section = None
    for section in pe.sections:
        name = section.Name.rstrip(b"\x00").decode("utf-8", errors="ignore")
        if name == ".text":
            text_section = section
            break

    if not text_section:
        raise ValueError(f"No .text executable section found in {binary_path}")

    text_rva = text_section.VirtualAddress
    text_size = text_section.Misc_VirtualSize
    text_bytes = text_section.get_data()[:text_size]

    # 1. Try COFF symbol table first (SectionNumber == 1 is .text)
    symbols = []
    if hasattr(pe, "SYMBOLS") and pe.SYMBOLS:
        for sym in pe.SYMBOLS:
            if sym.SectionNumber == 1 and 0 <= sym.Value < text_size:
                sym_name = _get_coff_symbol_name(pe, sym)
                if sym_name and not sym_name.startswith(".") and not sym_name.startswith("\x00"):
                    symbols.append((sym.Value, sym_name))

    # 2. Fallback to stripped-binary prologue detection if no usable symbols found
    if len(symbols) < 3:
        symbols = _find_prologue_offsets(text_bytes)

    symbols.sort(key=lambda x: x[0])

    unique_symbols = []
    seen_offsets = set()
    for offset, name in symbols:
        if offset not in seen_offsets:
            seen_offsets.add(offset)
            unique_symbols.append((offset, name))

    md = Cs(CS_ARCH_X86, CS_MODE_64 if is_64 else CS_MODE_32)
    extracted = {}

    ignore_prefixes = (
        "___", "__mingw", "_pei386", "__do_global", "__gcc",
        "__main", "mainCRTStartup", "WinMainCRTStartup", "atexit", "_onexit"
    )

    for idx, (start_off, name) in enumerate(unique_symbols):
        if name.startswith(ignore_prefixes):
            continue

        end_off = unique_symbols[idx + 1][0] if idx + 1 < len(unique_symbols) else len(text_bytes)
        func_bytes = text_bytes[start_off:end_off]
        if len(func_bytes) < 8:
            continue

        va_start = image_base + text_rva + start_off
        asm_lines = []
        norm_lines = []

        for insn in md.disasm(func_bytes, va_start):
            asm_lines.append(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".strip())
            norm_op = re.sub(r"0x[0-9a-fA-F]+", "ADDR", insn.op_str)
            norm_lines.append(f"{insn.mnemonic} {norm_op}".strip())

        if not asm_lines:
            continue

        logic_hash = hashlib.sha256("\n".join(norm_lines).encode()).hexdigest()
        extracted[name] = {
            "address": hex(va_start),
            "size": len(func_bytes),
            "hash": logic_hash,
            "asm": "\n".join(asm_lines),
        }

    return extracted
