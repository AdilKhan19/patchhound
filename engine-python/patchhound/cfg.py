import re
from pathlib import Path

BRANCH_MNEMONICS = {
    "jmp", "je", "jne", "jz", "jnz", "jg", "jge", "jl", "jle",
    "ja", "jae", "jb", "jbe", "js", "jns", "jo", "jno",
    "b", "beq", "bne", "bgt", "bge", "blt", "ble", "cbz", "cbnz",
}
TERMINATOR_MNEMONICS = {"ret", "retq", "retn", "hlt", "ud2"}

def build_basic_blocks(asm_text: str) -> list[dict]:
    """
    Splits disassembled function instructions into basic blocks (straight-line code
    ending at a branch, jump target, or return) and resolves control-flow edges.
    """
    instructions = []
    for line in asm_text.splitlines():
        if ": " not in line:
            continue
        addr_str, inst = line.split(": ", 1)
        addr = int(addr_str, 16)
        parts = inst.split(None, 1)
        mnemonic = parts[0].lower()
        op_str = parts[1] if len(parts) > 1 else ""
        instructions.append({"addr": addr, "text": inst, "mnemonic": mnemonic, "op_str": op_str})

    if not instructions:
        return []

    leaders = {instructions[0]["addr"]}
    addr_set = {ins["addr"] for ins in instructions}

    for idx, ins in enumerate(instructions):
        mnem = ins["mnemonic"]
        if mnem in BRANCH_MNEMONICS or mnem in TERMINATOR_MNEMONICS:
            if idx + 1 < len(instructions):
                leaders.add(instructions[idx + 1]["addr"])
            match = re.search(r"0x([0-9a-fA-F]+)", ins["op_str"])
            if match:
                target = int(match.group(1), 16)
                if target in addr_set:
                    leaders.add(target)

    blocks = []
    current_insns = []
    for ins in instructions:
        if ins["addr"] in leaders and current_insns:
            blocks.append(current_insns)
            current_insns = []
        current_insns.append(ins)
    if current_insns:
        blocks.append(current_insns)

    cfg_nodes = []
    for b_idx, b_insns in enumerate(blocks):
        start_addr = b_insns[0]["addr"]
        last = b_insns[-1]
        mnem = last["mnemonic"]
        edges = []

        if mnem in BRANCH_MNEMONICS:
            match = re.search(r"0x([0-9a-fA-F]+)", last["op_str"])
            if match:
                edges.append((int(match.group(1), 16), "branch"))
            if mnem not in {"jmp", "b"} and b_idx + 1 < len(blocks):
                edges.append((blocks[b_idx + 1][0]["addr"], "fallthrough"))
        elif mnem not in TERMINATOR_MNEMONICS and b_idx + 1 < len(blocks):
            edges.append((blocks[b_idx + 1][0]["addr"], "next"))

        cfg_nodes.append({
            "id": f"BB_{start_addr:x}",
            "start_addr": start_addr,
            "instructions": [i["text"] for i in b_insns],
            "edges": edges,
        })

    return cfg_nodes

def export_mermaid_cfg(path: str, findings: list[dict]) -> None:
    """Exports a GitHub-renderable Mermaid flowchart comparing v1 vs v2 Control Flow Graphs."""
    lines = [
        "# PatchHound Control Flow Graph (CFG) Comparison",
        "",
        "GitHub renders the Mermaid diagrams below automatically.",
        "",
    ]
    for item in findings:
        v1_blocks = build_basic_blocks(item.get("old_asm", ""))
        v2_blocks = build_basic_blocks(item.get("new_asm", ""))
        lines.extend([
            f"## `{item['label']}` — Basic Blocks: `{len(v1_blocks)}` (v1) → `{len(v2_blocks)}` (v2)",
            "",
            "### Patched Binary (v2) Control Flow",
            "```mermaid",
            "flowchart TD",
        ])
        valid_ids = {b["start_addr"]: b["id"] for b in v2_blocks}
        for blk in v2_blocks:
            preview = "<br/>".join(blk["instructions"][:4])
            if len(blk["instructions"]) > 4:
                preview += f"<br/>... (+{len(blk['instructions']) - 4} more)"
            preview = preview.replace('"', "'")
            lines.append(f'    {blk["id"]}["<b>{blk["id"]}</b><br/>{preview}"]')
            for target_addr, edge_label in blk["edges"]:
                if target_addr in valid_ids:
                    lines.append(f"    {blk['id']} -->|{edge_label}| {valid_ids[target_addr]}")
        lines.extend(["```", ""])

    Path(path).write_text("\n".join(lines), encoding="utf-8")
