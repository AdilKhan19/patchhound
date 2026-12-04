# PatchHound 

**Local-First AI Binary Diff & 1-Day Vulnerability Analyzer**

PatchHound bridges low-level binary analysis with local Large Language Models. It compares two compiled binaries (`v1` vs `v2`), filters out thousands of unchanged functions using Control Flow Graph (CFG) hashing, and uses local AI to explain security patches in plain English.

## Architecture
- **`core-rust/`**: High-performance Control Flow Graph (CFG) & stripped-binary function matcher.
- **`engine-python/`**: Disassembler bridge (Rizin/Ghidra), local LLM security auditor (Ollama), and MCP server.

## Status
**Active Development** — Building core v0.1.0 architecture.