import json
import os
import urllib.request
import ollama
from pydantic import BaseModel, Field

class PatchReport(BaseModel):
    risk_score: int = Field(..., ge=1, le=10, description="Security severity from 1 (low) to 10 (critical RCE)")
    vulnerability_type: str = Field(..., description="Category such as Stack Buffer Overflow, Integer Overflow, or Safe Refactor")
    summary: str = Field(..., description="Clear 2-sentence explanation of what changed between v1 and v2")
    exploitability_notes: str = Field(..., description="How an attacker could exploit the unpatched v1 behavior")

SYSTEM_PROMPT = """
You are an elite security researcher and reverse engineer analyzing binary patches.
Compare the OLD (v1) assembly against the NEW (v2) assembly of the same function.
Pay close attention to:
- Dangerous C calls replaced with bounded alternatives (e.g., strcpy -> strncpy, gets -> fgets)
- Added length/bounds/integer-overflow checks before memory allocations or copies
- Removed hardcoded strings, magic values, or authentication bypasses

Respond strictly in valid JSON with keys: risk_score (int 1-10), vulnerability_type (str), summary (str), exploitability_notes (str).
"""

def _call_openai_compatible(base_url: str, api_key: str, model: str, user_prompt: str) -> PatchReport:
    payload = json.dumps({
        "model": model,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
    }).encode("utf-8")

    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/chat/completions",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    content = body["choices"][0]["message"]["content"]
    return PatchReport.model_validate_json(content)

def _call_anthropic(api_key: str, model: str, user_prompt: str) -> PatchReport:
    payload = json.dumps({
        "model": model,
        "max_tokens": 1024,
        "system": SYSTEM_PROMPT,
        "messages": [{"role": "user", "content": user_prompt}],
    }).encode("utf-8")

    req = urllib.request.Request(
        "https://anthropic.com",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    with urllib.request.urlopen(req, timeout=45) as resp:
        body = json.loads(resp.read().decode("utf-8"))
    text = body["content"][0]["text"].strip()
    if text.startswith("```"):
        text = text.strip("`").removeprefix("json").strip()
    return PatchReport.model_validate_json(text)

def analyze_function_diff(
    func_name: str,
    old_asm: str,
    new_asm: str,
    model: str = "qwen2.5-coder:7b",
    provider: str = "ollama",
) -> PatchReport:
    user_prompt = (
        f"Function Name: {func_name}\n\n"
        f"=== OLD BINARY (v1) ASSEMBLY ===\n{old_asm[:4000]}\n\n"
        f"=== NEW BINARY (v2) ASSEMBLY ===\n{new_asm[:4000]}"
    )

    provider = provider.lower()
    if provider == "ollama":
        response = ollama.chat(
            model=model,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
            format=PatchReport.model_json_schema(),
        )
        return PatchReport.model_validate_json(response["message"]["content"])

    elif provider == "openai":
        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            raise RuntimeError("OPENAI_API_KEY environment variable is not set.")
        chosen_model = model if model != "qwen2.5-coder:7b" else "gpt-4o-mini"
        return _call_openai_compatible("https://openai.com", api_key, chosen_model, user_prompt)

    elif provider == "anthropic":
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise RuntimeError("ANTHROPIC_API_KEY environment variable is not set.")
        chosen_model = model if model != "qwen2.5-coder:7b" else "claude-3-5-sonnet-latest"
        return _call_anthropic(api_key, chosen_model, user_prompt)

    else:
        raise ValueError(f"Unsupported provider '{provider}'. Choose from: ollama, openai, anthropic.")
