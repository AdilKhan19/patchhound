from difflib import SequenceMatcher, unified_diff
import json
from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from patchhound.disassembler import extract_functions
from patchhound.analyzer import analyze_function_diff
from patchhound.rust_bridge import get_rust_fingerprint
from patchhound.cfg import export_mermaid_cfg
from patchhound.html_report import write_html_report

app = typer.Typer(help="PatchHound: Local-First AI Semantic Binary Diff & 1-Day Vulnerability Analyzer")
console = Console()

def align_modified_functions(old_funcs: list[dict], new_funcs: list[dict]) -> tuple[list[tuple[dict, dict]], int]:
    """
    1. Filters out all functions whose normalized logic hash is identical across v1 and v2
       (even when shifted to a new memory address).
    2. Pairs remaining changed functions by mnemonic sequence similarity.
    """
    old_hashes = {f["hash"] for f in old_funcs}
    new_hashes = {f["hash"] for f in new_funcs}

    unchanged_count = sum(1 for f in new_funcs if f["hash"] in old_hashes)
    unmatched_old = [f for f in old_funcs if f["hash"] not in new_hashes]
    unmatched_new = [f for f in new_funcs if f["hash"] not in old_hashes]

    pairs = []
    used_old = set()

    for nf in unmatched_new:
        best_idx = None
        best_ratio = 0.45
        for idx, of in enumerate(unmatched_old):
            if idx in used_old:
                continue
            ratio = SequenceMatcher(None, of["mnemonics"], nf["mnemonics"]).ratio()
            if ratio > best_ratio:
                best_ratio = ratio
                best_idx = idx
        if best_idx is not None:
            used_old.add(best_idx)
            pairs.append((unmatched_old[best_idx], nf))

    return pairs, unchanged_count

def compute_asm_diff(old_asm: str, new_asm: str, label: str) -> str:
    """Generates a unified diff of mnemonic+operand instructions without volatile addresses."""
    old_clean = [line.split(": ", 1)[1] if ": " in line else line for line in old_asm.splitlines()]
    new_clean = [line.split(": ", 1)[1] if ": " in line else line for line in new_asm.splitlines()]
    diff_lines = list(
        unified_diff(old_clean, new_clean, fromfile=f"v1 ({label})", tofile=f"v2 ({label})", lineterm="")
    )
    return "\n".join(diff_lines) if diff_lines else "(Address/constant relocation only)"

def write_markdown_report(path: str, old_bin: str, new_bin: str, findings: list[dict]) -> None:
    lines = [
        "# PatchHound Security & Binary Diff Report",
        "",
        f"- **Unpatched Binary (v1):** `{old_bin}`",
        f"- **Patched Binary (v2):** `{new_bin}`",
        f"- **Modified Functions Detected:** `{len(findings)}`",
        "",
    ]
    for item in findings:
        lines.extend([
            f"## Function: `{item['label']}`",
            f"- **Size Delta:** `{item['old_size']} B` -> `{item['new_size']} B`",
            f"- **Risk Score:** `{item.get('risk_score', 'N/A')}/10`",
            f"- **Classification:** `{item.get('vulnerability_type', 'Structural Diff Only')}`",
            "",
        ])
        if "summary" in item:
            lines.extend([
                "### AI Security Analysis",
                item["summary"],
                "",
                f"> **Exploitability Notes:** {item['exploitability_notes']}",
                "",
            ])
        lines.extend([
            "### Assembly Instruction Diff",
            "```diff",
            item["asm_diff"],
            "```",
            "",
        ])
    Path(path).write_text("\n".join(lines), encoding="utf-8")

def write_sarif_report(path: str, new_bin: str, findings: list[dict]) -> None:
    results = []
    for item in findings:
        results.append({
            "ruleId": "PATCHHOUND-001",
            "level": "error" if item.get("risk_score", 0) >= 7 else "warning",
            "message": {
                "text": item.get("summary") or f"Modified function logic detected in {item['label']}"
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": new_bin},
                    "region": {"startLine": 1}
                }
            }]
        })
    sarif = {
        "$schema": "https://schemastore.org",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "PatchHound",
                    "version": "0.7.0",
                    "informationUri": "https://github.com"
                }
            },
            "results": results
        }]
    }
    Path(path).write_text(json.dumps(sarif, indent=2), encoding="utf-8")

@app.command()
def diff(
    old_bin: str = typer.Argument(..., help="Path to unpatched binary (v1)"),
    new_bin: str = typer.Argument(..., help="Path to patched binary (v2)"),
    model: str = typer.Option("qwen2.5-coder:7b", "--model", "-m", help="Local Ollama model name"),
    provider: str = typer.Option("ollama", "--provider", "-p", help="LLM provider: ollama, openai, or anthropic"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Only run structural disassembly diff without LLM"),
    show_asm: bool = typer.Option(False, "--show-asm", help="Print instruction-level diff in terminal"),
    output: str = typer.Option(None, "--output", "-o", help="Export Markdown audit report (e.g. report.md)"),
    sarif: str = typer.Option(None, "--sarif", help="Export GitHub Code Scanning SARIF report (e.g. results.sarif)"),
    cfg_out: str = typer.Option(None, "--cfg", help="Export Mermaid Control Flow Graph Markdown (e.g. cfg.md)"),
    html_out: str = typer.Option(None, "--html", help="Export interactive dark-mode HTML report (e.g. report.html)"),
    json_out: bool = typer.Option(False, "--json", help="Print machine-readable JSON output for CI/CD pipelines"),
):
    """Compare two compiled binaries and explain security patches using local AI."""
    if not json_out:
        console.print(Panel.fit("[bold cyan]PatchHound v0.7.0[/bold cyan] — Semantic Binary Patch Analyzer"))

    fp_old = get_rust_fingerprint(old_bin)
    fp_new = get_rust_fingerprint(new_bin)
    if fp_old and fp_new:
        if not json_out:
            console.print(
                f"[dim]⚡ Rust Core Pre-Scan: {fp_new['format']} ({fp_new['architecture']}) | "
                f".text {fp_old['text_section_size']}B -> {fp_new['text_section_size']}B[/dim]"
            )
        if fp_old["text_sha256"] == fp_new["text_sha256"]:
            if json_out:
                print(json.dumps({"version": "0.7.0", "modified_count": 0, "findings": []}, indent=2))
            else:
                console.print("[bold green]✓ Identical .text section SHA-256 — binaries are functionally identical.[/bold green]")
            return

    old_funcs = extract_functions(old_bin)
    new_funcs = extract_functions(new_bin)
    changed, unchanged_count = align_modified_functions(old_funcs, new_funcs)

    if not json_out:
        console.print(
            f"[green]✓[/green] Analyzed [bold]{len(new_funcs)}[/bold] functions | "
            f"[dim]{unchanged_count} identical (filtered out)[/dim] | "
            f"[bold yellow]{len(changed)} modified[/bold yellow]\n"
        )

    if not changed:
        if json_out:
            print(json.dumps({"version": "0.7.0", "modified_count": 0, "findings": []}, indent=2))
        else:
            console.print("[bold green]No functional logic changes detected between binaries.[/bold green]")
        return

    findings = []

    if no_ai:
        table = Table(title="Modified Functions (Semantic Alignment)")
        table.add_column("v1 -> v2 Function", style="cyan", no_wrap=True)
        table.add_column("v1 Size", style="magenta")
        table.add_column("v2 Size", style="green")
        table.add_column("v1 Logic Hash", style="dim")
        table.add_column("v2 Logic Hash", style="dim")

        for old_d, new_d in changed:
            label = f"{old_d['name']} -> {new_d['name']}"
            asm_diff = compute_asm_diff(old_d["asm"], new_d["asm"], label)
            findings.append({
                "label": label,
                "old_size": old_d["size"],
                "new_size": new_d["size"],
                "asm_diff": asm_diff,
                "old_asm": old_d["asm"],
                "new_asm": new_d["asm"],
            })
            table.add_row(
                label,
                f"{old_d['size']} B",
                f"{new_d['size']} B",
                old_d["hash"][:12],
                new_d["hash"][:12],
            )
        if not json_out:
            console.print(table)
    else:
        report_table = Table(title="AI 1-Day Vulnerability & Patch Report", show_lines=True)
        report_table.add_column("Function", style="cyan", no_wrap=True)
        report_table.add_column("Risk", style="bold red", justify="center")
        report_table.add_column("Classification", style="yellow")
        report_table.add_column("Patch Summary & Exploitability", style="white")

        for old_d, new_d in changed:
            label = f"{old_d['name']} -> {new_d['name']}"
            asm_diff = compute_asm_diff(old_d["asm"], new_d["asm"], label)
            try:
                report = analyze_function_diff(label, old_d["asm"], new_d["asm"], model=model, provider=provider)
                details = f"{report.summary}\n[dim]Exploitability: {report.exploitability_notes}[/dim]"
                report_table.add_row(label, f"{report.risk_score}/10", report.vulnerability_type, details)
                findings.append({
                    "label": label,
                    "old_size": old_d["size"],
                    "new_size": new_d["size"],
                    "asm_diff": asm_diff,
                    "old_asm": old_d["asm"],
                    "new_asm": new_d["asm"],
                    **report.model_dump(),
                })
            except Exception as exc:
                report_table.add_row(label, "ERR", "LLM Connection Failed", str(exc))

        if not json_out:
            console.print(report_table)

    if show_asm and not json_out:
        for item in findings:
            console.print(Panel(Syntax(item["asm_diff"], "diff", theme="monokai"), title=item["label"]))

    if output:
        write_markdown_report(output, old_bin, new_bin, findings)
        if not json_out:
            console.print(f"[bold green]✓ Markdown report saved to {output}[/bold green]")

    if sarif:
        write_sarif_report(sarif, new_bin, findings)
        if not json_out:
            console.print(f"[bold green]✓ SARIF security report saved to {sarif}[/bold green]")

    if cfg_out:
        export_mermaid_cfg(cfg_out, findings)
        if not json_out:
            console.print(f"[bold green]✓ Mermaid Control Flow Graph saved to {cfg_out}[/bold green]")

    if html_out:
        write_html_report(html_out, old_bin, new_bin, findings)
        if not json_out:
            console.print(f"[bold green]✓ HTML dashboard saved to {html_out}[/bold green]")

    if json_out:
        clean_findings = [{k: v for k, v in f.items() if k not in {"old_asm", "new_asm"}} for f in findings]
        print(json.dumps({"version": "0.7.0", "modified_count": len(clean_findings), "findings": clean_findings}, indent=2))

if __name__ == "__main__":
    app()
