import json
from typing import Optional

from ..models import Finding, Confidence, ContractModel
from .llm_client import LLMClient

FP_REANALYSIS_SYSTEM_PROMPT = """You are a senior smart contract auditor. You are reviewing a potential
vulnerability flagged by Slither that was NOT confirmed by fuzzing.
Your job: determine if this is a real vulnerability or a false positive.

Be skeptical. Many Slither findings are false positives due to:
- Checks-effects-interactions pattern properly applied
- Reentrancy guards present (nonReentrant modifier)
- Access control already enforced upstream
- The flagged function is internal and only callable safely

Respond with JSON only:
{
  "verdict": "REAL" | "FALSE_POSITIVE",
  "confidence": "HIGH" | "MEDIUM" | "LOW",
  "reasoning": "one paragraph explanation",
  "key_evidence": "the specific code line or pattern that determined your verdict"
}"""


def get_function_source(contract: ContractModel, function_name: Optional[str]) -> str:
    if not function_name:
        return contract.source_code[:2000]

    lines = contract.source_code.splitlines()
    in_function = False
    brace_depth = 0
    result_lines = []

    for line in lines:
        stripped = line.strip()
        if not in_function:
            if f"function {function_name}" in stripped or f"function {function_name}(" in stripped:
                in_function = True
                result_lines.append(line)
                brace_depth += stripped.count("{") - stripped.count("}")
        else:
            result_lines.append(line)
            brace_depth += stripped.count("{") - stripped.count("}")
            if brace_depth <= 0:
                break

    return "\n".join(result_lines) if result_lines else contract.source_code[:2000]


def get_function_modifiers(contract: ContractModel, function_name: Optional[str]) -> list:
    if not function_name:
        return []
    for f in contract.functions:
        if f.get("name") == function_name:
            return f.get("modifiers", [])
    return []


def build_reanalysis_prompt(finding: Finding, contract: ContractModel) -> str:
    return f"""
SLITHER DETECTOR: {finding.detector}
SEVERITY: {finding.severity}
LOCATION: {finding.location.contract}::{finding.location.function} (line {finding.location.line_start})

FLAGGED CODE:
{finding.location.source_snippet}

FULL FUNCTION CONTEXT:
{get_function_source(contract, finding.location.function)}

SLITHER'S DESCRIPTION:
{finding.raw_slither.get('description', 'N/A') if finding.raw_slither else 'N/A'}

RELEVANT CONTRACT STATE VARIABLES:
{json.dumps([v for v in contract.state_variables], indent=2)}

MODIFIERS ON THIS FUNCTION:
{json.dumps(get_function_modifiers(contract, finding.location.function), indent=2)}

Is this a real vulnerability or a false positive?
"""


def reanalyze_with_llm(
    finding: Finding,
    llm: LLMClient,
    contracts: list,
) -> Finding:
    contract = next((c for c in contracts if c.name == finding.location.contract), None)
    if not contract:
        finding.confidence = Confidence.LIKELY
        return finding

    prompt = build_reanalysis_prompt(finding, contract)
    try:
        result = llm.call_json(FP_REANALYSIS_SYSTEM_PROMPT, prompt)
        if result.get("verdict") == "FALSE_POSITIVE":
            finding.suppressed = True
            finding.suppression_reason = result.get("reasoning", "LLM determined false positive")
            finding.confidence = Confidence.FP_SUPPRESSED
        else:
            finding.confidence = Confidence.LLM_CONFIRMED
    except Exception:
        # LLM call failed — leave as LIKELY, don't suppress
        finding.confidence = Confidence.LIKELY

    return finding
