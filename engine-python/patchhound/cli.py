from difflib import SequenceMatcher
import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from patchhound.disassembler import extract_functions
from patchhound.analyzer import analyze_function_diff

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
        best_ratio = 0.45  # Minimum structural similarity threshold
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

@app.command()
def diff(
    old_bin: str = typer.Argument(..., help="Path to unpatched binary (v1)"),
    new_bin: str = typer.Argument(..., help="Path to patched binary (v2)"),
    model: str = typer.Option("qwen2.5-coder:7b", "--model", "-m", help="Local Ollama model name"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Only run structural disassembly diff without LLM"),
):
    """Compare two compiled binaries and explain security patches using local AI."""
    console.print(Panel.fit("[bold cyan]PatchHound v0.3.0[/bold cyan] — Semantic Binary Patch Analyzer"))

    with console.status("[bold green]Disassembling and aligning functions..."):
        old_funcs = extract_functions(old_bin)
        new_funcs = extract_functions(new_bin)
        changed, unchanged_count = align_modified_functions(old_funcs, new_funcs)

    console.print(
        f"[green]✓[/green] Analyzed [bold]{len(new_funcs)}[/bold] functions | "
        f"[dim]{unchanged_count} identical (filtered out)[/dim] | "
        f"[bold yellow]{len(changed)} modified[/bold yellow]\n"
    )

    if not changed:
        console.print("[bold green]No functional logic changes detected between binaries.[/bold green]")
        return

    if no_ai:
        table = Table(title="Modified Functions (Semantic Alignment)")
        table.add_column("v1 -> v2 Function", style="cyan", no_wrap=True)
        table.add_column("v1 Size", style="magenta")
        table.add_column("v2 Size", style="green")
        table.add_column("v1 Logic Hash", style="dim")
        table.add_column("v2 Logic Hash", style="dim")

        for old_d, new_d in changed:
            label = f"{old_d['name']} -> {new_d['name']}"
            table.add_row(
                label,
                f"{old_d['size']} B",
                f"{new_d['size']} B",
                old_d["hash"][:12],
                new_d["hash"][:12],
            )
        console.print(table)
        return

    report_table = Table(title="AI 1-Day Vulnerability & Patch Report", show_lines=True)
    report_table.add_column("Function", style="cyan", no_wrap=True)
    report_table.add_column("Risk", style="bold red", justify="center")
    report_table.add_column("Classification", style="yellow")
    report_table.add_column("Patch Summary & Exploitability", style="white")

    for old_d, new_d in changed:
        label = f"{old_d['name']} -> {new_d['name']}"
        with console.status(f"Auditing [bold]{label}[/bold] with [cyan]{model}[/cyan]..."):
            try:
                report = analyze_function_diff(label, old_d["asm"], new_d["asm"], model=model)
                details = f"{report.summary}\n[dim]Exploitability: {report.exploitability_notes}[/dim]"
                report_table.add_row(label, f"{report.risk_score}/10", report.vulnerability_type, details)
            except Exception as exc:
                report_table.add_row(label, "ERR", "LLM Connection Failed", str(exc))

    console.print(report_table)

if __name__ == "__main__":
    app()
