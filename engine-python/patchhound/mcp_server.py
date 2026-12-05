import json
from mcp.server.fastmcp import FastMCP
from patchhound.disassembler import extract_pe_functions
from patchhound.analyzer import analyze_function_diff

mcp = FastMCP("PatchHound Binary Diff Engine")


@mcp.tool()
def diff_binaries_structural(old_binary_path: str, new_binary_path: str) -> str:
    """
    Disassembles two compiled binaries (v1 vs v2), filters out identical functions
    via normalized logic hashing, and returns the exact x86/x64 assembly diffs
    of modified functions.
    """
    old_funcs = extract_pe_functions(old_binary_path)
    new_funcs = extract_pe_functions(new_binary_path)

    changes = []
    for name, new_data in new_funcs.items():
        if name in old_funcs and old_funcs[name]["hash"] != new_data["hash"]:
            changes.append({
                "function": name,
                "v1_size_bytes": old_funcs[name]["size"],
                "v2_size_bytes": new_data["size"],
                "v1_assembly": old_funcs[name]["asm"][:3000],
                "v2_assembly": new_data["asm"][:3000],
            })

    return json.dumps({
        "total_functions_analyzed": len(new_funcs),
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
    old_funcs = extract_pe_functions(old_binary_path)
    new_funcs = extract_pe_functions(new_binary_path)

    reports = []
    for name, new_data in new_funcs.items():
        if name in old_funcs and old_funcs[name]["hash"] != new_data["hash"]:
            report = analyze_function_diff(
                name, old_funcs[name]["asm"], new_data["asm"], model=ollama_model
            )
            reports.append({
                "function": name,
                **report.model_dump(),
            })

    return json.dumps({"patch_audit_reports": reports}, indent=2)


def run_server():
    mcp.run(transport="stdio")


if __name__ == "__main__":
    run_server()