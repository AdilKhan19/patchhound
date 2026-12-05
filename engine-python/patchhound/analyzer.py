import ollama
from pydantic import BaseModel, Field


class PatchReport(BaseModel):
    risk_score: int = Field(..., ge=1, le=10, description="Security severity from 1 (low) to 10 (critical RCE)")
    vulnerability_type: str = Field(..., description="Category such as Stack Buffer Overflow, Auth Bypass, or Safe Refactor")
    summary: str = Field(..., description="Clear 2-sentence explanation of what changed between v1 and v2")
    exploitability_notes: str = Field(..., description="How an attacker could exploit the unpatched v1 behavior")


SYSTEM_PROMPT = """
You are an elite security researcher and reverse engineer analyzing binary patches.
Compare the OLD (v1) x86_64 assembly against the NEW (v2) x86_64 assembly of the same function.
Pay close attention to:
- Dangerous C calls replaced with bounded alternatives (e.g., strcpy -> strncpy, gets -> fgets)
- Added length/bounds checks before memory copies
- Removed hardcoded strings, magic values, or authentication bypasses

Respond strictly in valid JSON matching the requested schema.
"""


def analyze_function_diff(
    func_name: str,
    old_asm: str,
    new_asm: str,
    model: str = "qwen2.5-coder:7b",
) -> PatchReport:
    user_prompt = (
        f"Function Name: {func_name}\n\n"
        f"=== OLD BINARY (v1) ASSEMBLY ===\n{old_asm[:4000]}\n\n"
        f"=== NEW BINARY (v2) ASSEMBLY ===\n{new_asm[:4000]}"
    )

    response = ollama.chat(
        model=model,
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        format=PatchReport.model_json_schema(),
    )
    return PatchReport.model_validate_json(response["message"]["content"])