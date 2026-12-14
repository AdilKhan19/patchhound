# PatchHound 

[![M8ven Score](https://m8ven.ai/badge/mcp/adilkhan19-patchhound-76a2jz?v=3e0d8453fe30c98a59486fe395ef9669)](https://m8ven.ai/mcp/adilkhan19-patchhound-76a2jz?s=readme)

**Local-First AI Semantic Binary Diff & 1-Day Vulnerability Analyzer (CLI + MCP Server)**

[![PatchHound CI](https://github.com)](https://github.com)
[![License: MIT](https://shields.io)](LICENSE)
[![Rust](https://shields.io)](core-rust/)
[![Python](https://shields.io)](engine-python/)

**PatchHound** bridges low-level reverse engineering with local Large Language Models and the **Model Context Protocol (MCP)**. Feed it an unpatched binary (`v1`) and a patched binary (`v2`): PatchHound disassembles the machine code, filters out unchanged functions using address-normalized logic hashing, aligns shifted functions via mnemonic similarity, and explains hidden security fixes in plain English.

---

##  Why PatchHound?
- **Zero-Cloud Privacy:** Runs 100% offline with [Ollama](https://ollama.com)—analyze proprietary firmware, closed-source patches, or malware without leaking binaries to cloud APIs.
- **Address-Normalized Logic Hashing:** Relocated functions with shifted memory addresses are automatically deduplicated so you only audit real logic changes.
- **Stripped Binary Support:** Recovers function boundaries directly from x86/x64 prologues even when debug symbols are completely stripped.
- **Native MCP Server for AI Agents:** Plug `patchhound-mcp` directly into **Claude Code, Cursor, or Windsurf** so your AI assistant can diff compiled binaries autonomously.
- **Hybrid Rust + Python Architecture:** High-speed PE/ELF section & rolling opcode fingerprinting in Rust (`core-rust/`) paired with Capstone disassembly & Pydantic-enforced LLM auditing (`engine-python/`).

---

##  Quickstart
### 3. Generate Visual Control Flow Graphs & CI/CD JSON Output
```bash
# Export a GitHub-renderable Mermaid flowchart of modified basic blocks
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe --no-ai --cfg cfg_diff.md

# Output machine-readable JSON for automated CI/CD security pipelines
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe --no-ai --json
```

### 1. Install
```bash
git clone https://github.com
cd patchhound
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1
python -m pip install -e ./engine-python
```

### 2. Run a Structural Binary Diff (No LLM Required)

```bash
PYTHONPATH=engine-python python -m patchhound.cli samples/vuln_v1.exe samples/patched_v2.exe --no-ai --show-asm

PYTHONPATH=engine-python python -m patchhound.cli samples/vuln_v1.exe samples/patched_v2.exe --no-ai --output audit_report.md --sarif results.sarif
```
**Example Output:**
```text
╭────────────────────────────────────────────────────────╮
│ PatchHound v0.3.0 — Semantic Binary Patch Analyzer     │
╰────────────────────────────────────────────────────────╯
✓ Analyzed 47 functions | 44 identical (filtered out) | 2 modified

         Modified Functions (Semantic Alignment)
┏━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━┳━━━━━━━━━━━━━━┓
┃ v1 -> v2 Function ┃ v1 Size ┃ v2 Size ┃ v1 Logic Hash┃ v2 Logic Hash┃
┡━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━╇━━━━━━━━━━━━━━┩
│ sub_859 -> sub_865│ 183 B   │ 187 B   │ e4327d137697 │ d38e155abb19 │
└───────────────────┴─────────┴─────────┴──────────────┴──────────────┘
```

### 3. Run Full AI 1-Day Vulnerability Audit (Requires Local Ollama)
```bash
ollama pull qwen2.5-coder:7b
PYTHONPATH=engine-python python -m patchhound.cli samples/vuln_v1.exe samples/patched_v2.exe
```

---

##  Using PatchHound as an MCP Server (Claude Desktop / Cursor)
Add this to your MCP configuration (`claude_desktop_config.json` or `.cursor/mcp.json`):
```json
{
  "mcpServers": {
    "patchhound": {
      "command": "python",
      "args": ["-m", "patchhound.mcp_server"]
    }
  }
}
```

Your AI agent now has access to:
- `diff_binaries_structural(old_binary_path, new_binary_path)`
- `audit_binary_patch_with_local_ai(old_binary_path, new_binary_path, ollama_model)`

---

## ⚙️ Use PatchHound in GitHub Actions (CI/CD Security Audits)
Drop PatchHound into any repository's workflow (`.github/workflows/binary-audit.yml`) to automatically audit compiled release artifacts and upload SARIF alerts to GitHub's **Security** tab:

```yaml
name: Binary Patch Security Audit
on: [pull_request]

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - name: Run PatchHound Diff
        uses: AdilKhan19/patchhound@v0.7.0
        with:
          old_binary: "build/app_v1"
          new_binary: "build/app_v2"
          sarif_output: "patchhound.sarif"
      - name: Upload SARIF to GitHub Code Scanning
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: patchhound.sarif
```

## 🖥️ Export Dark-Mode HTML Security Dashboards
Generate a standalone, browser-ready HTML security diff report with risk badges and instruction-level diffs:
```bash
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe --no-ai --html audit_report.html
```

##  Repository Architecture
```text
patchhound/
├── .github/workflows/  # Automated CI pipeline (Rust Cargo + Python Capstone tests)
├── core-rust/          # Native PE/ELF parser & rolling 64-byte block signature engine
├── engine-python/      # Capstone disassembler, mnemonic aligner, Ollama auditor & MCP server
└── samples/            # Ground-truth C test cases (stack buffer overflow + auth bypass)
```
