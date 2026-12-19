import json
from pathlib import Path
from patchhound.cfg import build_basic_blocks, export_mermaid_cfg
from patchhound.cli import align_modified_functions, compute_asm_diff, write_markdown_report, write_sarif_report
from patchhound.html_report import write_html_report

SAMPLE_ASM_V1 = """
0x1000: push rbp
0x1001: mov rbp, rsp
0x1004: call 0x2000
0x1009: pop rbp
0x100a: ret
""".strip()

SAMPLE_ASM_V2 = """
0x1050: push rbp
0x1051: mov rbp, rsp
0x1054: cmp rdi, 0
0x1058: je 0x1065
0x105a: call 0x2050
0x1065: pop rbp
0x1066: ret
""".strip()

def test_basic_block_cfg_splitting():
    blocks = build_basic_blocks(SAMPLE_ASM_V2)
    assert len(blocks) >= 2
    assert blocks[0]["id"] == "BB_1050"

def test_align_modified_functions_filters_identical():
    old_funcs = [
        {"name": "same_fn", "hash": "aaa111", "size": 32, "mnemonics": ["push", "pop", "ret"], "asm": SAMPLE_ASM_V1},
        {"name": "vuln_fn", "hash": "old999", "size": 40, "mnemonics": ["push", "mov", "call", "pop", "ret"], "asm": SAMPLE_ASM_V1},
    ]
    new_funcs = [
        {"name": "same_fn_shifted", "hash": "aaa111", "size": 32, "mnemonics": ["push", "pop", "ret"], "asm": SAMPLE_ASM_V1},
        {"name": "patched_fn", "hash": "new888", "size": 52, "mnemonics": ["push", "mov", "cmp", "je", "call", "pop", "ret"], "asm": SAMPLE_ASM_V2},
    ]
    changed, unchanged_count = align_modified_functions(old_funcs, new_funcs)
    assert unchanged_count == 1
    assert len(changed) == 1
    assert changed[0][0]["name"] == "vuln_fn"
    assert changed[0][1]["name"] == "patched_fn"

def test_report_exporters(tmp_path: Path):
    asm_diff = compute_asm_diff(SAMPLE_ASM_V1, SAMPLE_ASM_V2, "vuln_fn -> patched_fn")
    findings = [{
        "label": "vuln_fn -> patched_fn",
        "old_size": 40,
        "new_size": 52,
        "asm_diff": asm_diff,
        "old_asm": SAMPLE_ASM_V1,
        "new_asm": SAMPLE_ASM_V2,
        "risk_score": 8,
        "vulnerability_type": "Null Pointer / Bounds Check",
        "summary": "Added input validation before call.",
        "exploitability_notes": "Unchecked input in v1.",
    }]

    md_file = tmp_path / "report.md"
    sarif_file = tmp_path / "report.sarif"
    cfg_file = tmp_path / "cfg.md"
    html_file = tmp_path / "report.html"

    write_markdown_report(str(md_file), "v1.bin", "v2.bin", findings)
    write_sarif_report(str(sarif_file), "v2.bin", findings)
    export_mermaid_cfg(str(cfg_file), findings)
    write_html_report(str(html_file), "v1.bin", "v2.bin", findings)

    assert "PatchHound Security & Binary Diff Report" in md_file.read_text(encoding="utf-8")
    sarif_data = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif_data["runs"][0]["tool"]["driver"]["name"] == "PatchHound"
    assert "flowchart TD" in cfg_file.read_text(encoding="utf-8")
    assert "PatchHound Security" in html_file.read_text(encoding="utf-8")