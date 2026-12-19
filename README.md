# PatchHound 

**Local-First AI Semantic Binary Diff & 1-Day Vulnerability Analyzer (CLI + MCP Server + GitHub Action)**

[![PatchHound CI](https://github.com)](https://github.com)
[![License: MIT](https://shields.io)](LICENSE)
[![Rust](https://shields.io)](core-rust/)
[![Python](https://shields.io)](engine-python/)

**PatchHound** bridges low-level reverse engineering with Large Language Models, Control Flow Graph (CFG) analysis, and the **Model Context Protocol (MCP)**. Feed it an unpatched binary (`v1`) and a patched binary (`v2`): PatchHound disassembles x86, x86_64 (`endbr64` / CET), and ARM64 machine code, filters out unchanged functions via address-normalized logic hashing, aligns shifted functions, and explains security fixes in plain English.

---

## Key Features
- **Zero-Cloud Privacy + Multi-Provider Flexibility:** Runs 100% offline with [Ollama](https://ollama.com) by default, or switch to `--provider openai` / `--provider anthropic` for cloud audits.
- **Multi-Architecture & Stripped Binary Support:** Disassembles Windows PE and Linux ELF binaries (`x86`, `x86_64`, `ARM64`), recovering function boundaries from compiler prologues even when debug symbols are stripped.
- **Basic-Block Control Flow Graphs (`--cfg`):** Generates GitHub-renderable Mermaid flowcharts comparing execution paths across binary versions.
- **Rich Reporting Suite:** Export terminal diffs (`--show-asm`), dark-mode HTML dashboards (`--html`), Markdown CVE writeups (`--output`), GitHub Code Scanning SARIF (`--sarif`), and CI/CD JSON (`--json`).
- **Native MCP Server (`patchhound.mcp_server`):** Plug PatchHound directly into **Claude Code, Cursor, or Windsurf** so AI agents can diff compiled binaries autonomously.
- **GitHub Marketplace Action (`action.yml`):** Audit compiled release binaries automatically on pull requests.

---

## Quickstart

### 1. Install
```bash
git clone https://github.com
cd patchhound
python -m venv .venv
source .venv/bin/activate  # On Windows: .\.venv\Scripts\Activate.ps1
python -m pip install -e ./engine-python
```

### 2. Run Structural Diff, Visual CFG & HTML Dashboard (No LLM Required)
```bash
# View aligned modified functions + unified instruction diff
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe --no-ai --show-asm

# Export dark-mode HTML dashboard, Mermaid CFG flowchart & SARIF report
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe --no-ai --html report.html --cfg cfg.md --sarif results.sarif
```

### 3. Run AI 1-Day Vulnerability Audit (Local Ollama or Cloud APIs)
```bash
# Local offline audit via Ollama (default)
ollama pull qwen2.5-coder:7b
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe

# Or use OpenAI / Anthropic
PYTHONPATH=engine-python python -m patchhound.cli samples/cve_v1.exe samples/cve_v2.exe --provider openai
```

---

## Use PatchHound in GitHub Actions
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

---

## Use PatchHound as an MCP Server (Claude Desktop / Cursor)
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

---

## Repository Architecture
```text
patchhound/
├── .github/workflows/  # Automated CI pipeline (Rust Cargo + pytest + Capstone CLI)
├── action.yml          # Reusable GitHub Marketplace Action definition
├── core-rust/          # Native PE/ELF parser & rolling 64-byte block signature engine
├── engine-python/      # Multi-arch disassembler, CFG builder, LLM auditor & MCP server
├── samples/            # Ground-truth C test cases (buffer overflow, auth bypass, int overflow)
└── tests/              # Automated pytest unit & integration test suite
```
