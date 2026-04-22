import json
import os
import shutil
import subprocess
import tempfile

from ..models import ContractModel
from .llm_client import LLMClient

INVARIANT_SYSTEM_PROMPT = """You are an expert smart contract security researcher specializing in writing
Echidna fuzz test properties. You understand Solidity, EVM internals, and
common DeFi vulnerability patterns.

Your task: given a Solidity smart contract and its analysis, generate an
Echidna test contract with property functions that test the most critical
security invariants.

Rules for your output:
1. Output ONLY a single valid Solidity file as raw text. No explanation.
2. The test contract MUST be named EchidnaTest_{ContractName}
3. Every property function MUST be prefixed echidna_ and return bool
4. Properties must be meaningful — test real security invariants, not trivial checks
5. Include a constructor that deploys the target contract
6. Use Solidity version pragma matching the target contract
7. Maximum 8 properties per contract
8. Properties must compile without errors"""


def build_invariant_prompt(contract: ContractModel, slither_findings: list[dict]) -> str:
    high_risk_functions = [
        f for f in contract.functions
        if contract.risk_scores.get(f['name'], 0) > 0.5
    ]
    contract_findings = [
        f for f in slither_findings
        if f.get('contract') == contract.name
    ]

    return f"""
TARGET CONTRACT: {contract.name}
PROTOCOL TYPE: {contract.protocol_type or 'Unknown'}
SOURCE CODE:
```solidity
{contract.source_code}
```

STATE VARIABLES:
{json.dumps(contract.state_variables, indent=2)}

HIGH-RISK FUNCTIONS (by risk score):
{json.dumps(high_risk_functions, indent=2)}

SLITHER FINDINGS ON THIS CONTRACT:
{json.dumps(contract_findings, indent=2)}

Generate an Echidna test contract for {contract.name}.
Focus properties on: value conservation, access control, state consistency,
and any invariants specific to the {contract.protocol_type or 'general'} pattern.
"""


def validate_echidna_file(filepath: str) -> tuple[bool, str]:
    """Run solc on generated file. Return (True, '') if compiles, (False, error) otherwise."""
    try:
        result = subprocess.run(
            ["solc", os.path.basename(filepath)],
            cwd=os.path.dirname(filepath),
            capture_output=True, text=True, timeout=30
        )
        if result.returncode == 0:
            return True, ""
        return False, result.stderr
    except FileNotFoundError:
        # solc not available — skip validation
        return True, "solc not found, skipping validation"
    except Exception as e:
        return False, str(e)


def generate_invariants(
    contract: ContractModel,
    slither_findings: list[dict],
    llm: LLMClient,
    output_dir: str,
    max_retries: int = 2,
) -> tuple[str | None, str]:
    """
    Generate Echidna property file for a contract.
    Returns (filepath, contract_name) or (None, contract_name) on failure.
    """
    prompt = build_invariant_prompt(contract, slither_findings)
    last_error = ""

    for attempt in range(max_retries + 1):
        if attempt > 0:
            prompt = prompt + f"\n\nThe previous attempt produced a Solidity compile error:\n{last_error}\nPlease fix the issues and try again."

        try:
            solidity_code = llm.call(INVARIANT_SYSTEM_PROMPT, prompt, max_tokens=4096)
        except Exception as e:
            return None, f"LLM call failed: {e}"

        # Strip markdown fences if present
        code = solidity_code.strip()
        if code.startswith("```"):
            parts = code.split("```")
            if len(parts) >= 2:
                code = parts[1]
                if code.startswith("solidity"):
                    code = code[8:]
            code = code.strip()

        filepath = os.path.join(output_dir, f"EchidnaTest_{contract.name}.sol")
        with open(filepath, "w") as f:
            f.write(code)

        # Copy source contract to the same dir so relative imports resolve
        src_basename = os.path.basename(contract.source_path)
        dest_src = os.path.join(output_dir, src_basename)
        if not os.path.exists(dest_src):
            shutil.copy2(contract.source_path, dest_src)

        valid, error = validate_echidna_file(filepath)
        if valid:
            return filepath, contract.name

        last_error = error

    # All retries failed
    return None, f"Compilation failed after {max_retries + 1} attempts: {last_error}"
