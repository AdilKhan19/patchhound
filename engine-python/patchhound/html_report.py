import html
from pathlib import Path

def write_html_report(path: str, old_bin: str, new_bin: str, findings: list[dict]) -> None:
    """Generates a self-contained dark-mode HTML security diff dashboard."""
    cards = []
    for item in findings:
        risk = item.get("risk_score", "N/A")
        vuln_type = html.escape(str(item.get("vulnerability_type", "Structural Diff")))
        summary = html.escape(str(item.get("summary", "Instruction-level logic modification detected.")))
        asm_escaped = html.escape(item.get("asm_diff", ""))
        badge_color = "#ef4444" if isinstance(risk, int) and risk >= 7 else "#f59e0b"

        cards.append(f"""
        <div class="card">
          <div class="card-header">
            <h2>{html.escape(item['label'])}</h2>
            <span class="badge" style="background:{badge_color}">Risk: {risk}/10 · {vuln_type}</span>
          </div>
          <p class="meta">Size Delta: <code>{item['old_size']} B</code> → <code>{item['new_size']} B</code></p>
          <p class="summary">{summary}</p>
          <pre><code>{asm_escaped}</code></pre>
        </div>
        """)

    page = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>PatchHound Security Diff Report</title>
  <style>
    body {{ background: #0d1117; color: #c9d1d9; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 0; padding: 2rem; }}
    .container {{ max-width: 960px; margin: auto; }}
    h1 {{ color: #58a6ff; border-bottom: 1px solid #30363d; padding-bottom: 0.5rem; }}
    .card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 1.25rem; margin-top: 1.5rem; }}
    .card-header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.5rem; }}
    .badge {{ color: #fff; font-weight: 600; padding: 0.25rem 0.65rem; border-radius: 999px; font-size: 0.85rem; }}
    .meta {{ color: #8b949e; font-size: 0.9rem; }}
    pre {{ background: #010409; border: 1px solid #30363d; border-radius: 6px; padding: 1rem; overflow-x: auto; font-size: 0.85rem; color: #e6edf3; }}
  </style>
</head>
<body>
  <div class="container">
    <h1>🐕‍🦺 PatchHound Security &amp; Binary Diff Report</h1>
    <p class="meta"><strong>v1:</strong> <code>{html.escape(old_bin)}</code> &nbsp;|&nbsp; <strong>v2:</strong> <code>{html.escape(new_bin)}</code> &nbsp;|&nbsp; <strong>Modified Functions:</strong> {len(findings)}</p>
    {''.join(cards)}
  </div>
</body>
</html>"""
    Path(path).write_text(page, encoding="utf-8")
