import json
from pathlib import Path
import shutil
import subprocess

def find_rust_core_binary() -> str | None:
    """Locates the compiled patchhound-core executable if available on the system."""
    repo_root = Path(__file__).resolve().parents[2]
    candidates = [
        repo_root / "core-rust" / "target" / "release" / "patchhound-core",
        repo_root / "core-rust" / "target" / "release" / "patchhound-core.exe",
    ]
    for path in candidates:
        if path.exists():
            return str(path)
    return shutil.which("patchhound-core")

def get_rust_fingerprint(binary_path: str) -> dict | None:
    """
    Calls the native Rust core engine to extract fast .text SHA-256 and
    64-byte rolling block signatures. Returns None if Rust binary isn't built.
    """
    rust_bin = find_rust_core_binary()
    if not rust_bin:
        return None
    try:
        proc = subprocess.run(
            [rust_bin, binary_path],
            capture_output=True,
            text=True,
            timeout=10,
            check=True,
        )
        return json.loads(proc.stdout)
    except Exception:
        return None
