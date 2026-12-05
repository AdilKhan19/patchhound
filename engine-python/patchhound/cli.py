import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from patchhound.disassembler import extract_pe_functions
from patchhound.analyzer import analyze_function_diff

app = typer.Typer(help="PatchHound: Local-First AI Semantic Binary Diff & 1-Day Vulnerability Analyzer")
console = Console()


@app.command()
def diff(
    old_bin: str = typer.Argument(..., help="Path to unpatched binary (v1)"),
    new_bin: str = typer.Argument(..., help="Path to patched binary (v2)"),
    model: str = typer.Option("qwen2.5-coder:7b", "--model", "-m", help="Local Ollama model name"),
    no_ai: bool = typer.Option(False, "--no-ai", help="Only run structural disassembly diff without LLM"),
):
    """Compare two compiled binaries and explain security patches using local AI."""
    console.print(Panel.fit("[bold cyan]PatchHound v0.2.0[/bold cyan] — Semantic Binary Patch Analyzer"))

    with console.status("[bold green]Disassembling and hashing functions..."):
        old_funcs = extract_pe_functions(old_bin)
        new_funcs = extract_pe_functions(new_bin)

    changed = []
    unchanged_count = 0

    for name, new_data in new_funcs.items():
        if name in old_funcs:
            if old_funcs[name]["hash"] != new_data["hash"]:
                changed.append((name, old_funcs[name], new_data))
            else:
                unchanged_count += 1

    console.print(
        f"[green]✓[/green] Analyzed [bold]{len(new_funcs)}[/bold] functions | "
        f"[dim]{unchanged_count} identical (filtered out)[/dim] | "
        f"[bold yellow]{len(changed)} modified[/bold yellow]\n"
    )

    if not changed:
        console.print("[bold green]No functional logic changes detected between binaries.[/bold green]")
        return

    if no_ai:
        table = Table(title="Modified Functions (Structural Diff)")
        table.add_column("Function", style="cyan", no_wrap=True)
        table.add_column("v1 Size", style="magenta")
        table.add_column("v2 Size", style="green")
        table.add_column("v1 Logic Hash", style="dim")
        table.add_column("v2 Logic Hash", style="dim")

        for name, old_d, new_d in changed:
            table.add_row(
                name,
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

    for name, old_d, new_d in changed:
        with console.status(f"Auditing [bold]{name}[/bold] with [cyan]{model}[/cyan]..."):
            try:
                report = analyze_function_diff(name, old_d["asm"], new_d["asm"], model=model)
                details = f"{report.summary}\n[dim]Exploitability: {report.exploitability_notes}[/dim]"
                report_table.add_row(name, f"{report.risk_score}/10", report.vulnerability_type, details)
            except Exception as exc:
                report_table.add_row(name, "ERR", "LLM Connection Failed", str(exc))

    console.print(report_table)


if __name__ == "__main__":
    app()