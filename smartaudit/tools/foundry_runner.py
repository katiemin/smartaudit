import json
import os
import subprocess
from typing import Optional


def run_foundry(project_root: str) -> Optional[dict]:
    """
    Run `forge test --json` if foundry.toml exists.
    Returns parsed test results or None if not a Foundry project.
    """
    if not os.path.exists(os.path.join(project_root, "foundry.toml")):
        return None

    try:
        result = subprocess.run(
            ["forge", "test", "--json", "--fuzz-runs", "10000"],
            cwd=project_root,
            capture_output=True,
            text=True,
            timeout=300
        )
    except FileNotFoundError:
        return {"error": "forge binary not found", "raw": ""}
    except subprocess.TimeoutExpired:
        return {"error": "forge test timed out", "raw": ""}

    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        # forge test JSON output sometimes has non-JSON preamble — strip it
        lines = result.stdout.split('\n')
        for i, line in enumerate(lines):
            if line.strip().startswith('{'):
                try:
                    return json.loads('\n'.join(lines[i:]))
                except Exception:
                    pass
        return {"error": "could not parse forge output", "raw": result.stdout}


def get_foundry_version(project_root: str) -> Optional[str]:
    try:
        result = subprocess.run(
            ["forge", "--version"],
            capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip().split("\n")[0]
    except Exception:
        return None
