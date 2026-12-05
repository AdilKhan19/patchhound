import json

try:
    from mcp.server.mcpserver import MCPServer  # mcp >= 2.0
except ImportError:
    from mcp.server.fastmcp import FastMCP as MCPServer  # mcp < 2.0

from patchhound.disassembler import extract_functions
from patchhound.cli import align_modified_functions
from patchhound.analyzer import analyze_function_diff

mcp = MCPServer("PatchHound Binary Diff Engine")

@mcp.tool()
def diff_binaries_structural(old_binary_path: str, new_binary_path: str) -> str:
    """
    Disassembles two compiled binaries (PE or ELF), filters out identical functions
    via normalized logic hashing, aligns shifted functions, and returns the exact
    x86/x64 assembly diffs of modified functions.
    """
    old_funcs = extract_functions(old_binary_path)
    new_funcs = extract_functions(new_binary_path)
    changed, unchanged_count = align_modified_functions(old_funcs, new_funcs)

    changes = []
    for old_d, new_d in changed:
        changes.append({
            "v1_function": old_d["name"],
            "v2_function": new_d["name"],
            "v1_size_bytes": old_d["size"],
            "v2_size_bytes": new_d["size"],
            "v1_assembly": old_d["asm"][:3000],
            "v2_assembly": new_d["asm"][:3000],
        })

    return json.dumps({
        "total_functions_analyzed": len(new_funcs),
        "unchanged_filtered_out": unchanged_count,
        "modified_functions_count": len(changes),
        "modified_functions": changes,
    }, indent=2)

@mcp.tool()
def audit_binary_patch_with_local_ai(
    old_binary_path: str,
    new_binary_path: str,
    ollama_model: str = "qwen2.5-coder:7b",
) -> str:
    """
    Finds all modified functions between two compiled binaries and uses a local
    Ollama LLM to generate a 1-day vulnerability risk report in JSON.
    """
    old_funcs = extract_functions(old_binary_path)
    new_funcs = extract_functions(new_binary_path)
    changed, _ = align_modified_functions(old_funcs, new_funcs)

    reports = []
    for old_d, new_d in changed:
        label = f"{old_d['name']} -> {new_d['name']}"
        report = analyze_function_diff(
            label, old_d["asm"], new_d["asm"], model=ollama_model
        )
        reports.append({
            "function": label,
            **report.model_dump(),
        })

    return json.dumps({"patch_audit_reports": reports}, indent=2)

def run_server():
    mcp.run(transport="stdio")

if __name__ == "__main__":
    run_server()