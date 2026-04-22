from ..models import Finding, ContractModel
from .llm_client import LLMClient
from .fp_reanalyzer import get_function_source

REPORT_SYSTEM_PROMPT = """You are writing entries for a professional smart contract audit report.
Your writing is precise, technical, and actionable. You write for an
audience of Solidity developers who need to understand and fix the issue.

For each finding you will produce:
1. A clear one-sentence description of what the vulnerability is
2. A step-by-step exploit narrative: exactly how an attacker would exploit it
3. A specific code-level remediation with a before/after diff

Respond with JSON only:
{
  "description": "one sentence, technical, specific",
  "exploit_narrative": "numbered step-by-step attack scenario",
  "remediation": "specific code change with before/after, not generic advice"
}"""


def build_report_prompt(finding: Finding, contract: ContractModel) -> str:
    counter_ex = ""
    if finding.counter_example:
        counter_ex = f"\nECHIDNA COUNTEREXAMPLE:\n{finding.counter_example.raw_output}"

    return f"""
VULNERABILITY: {finding.title}
DETECTOR: {finding.detector}
SEVERITY: {finding.severity}
CONFIDENCE: {finding.confidence}
LOCATION: {finding.location.contract}::{finding.location.function}

VULNERABLE CODE:
{finding.location.source_snippet}
{counter_ex}

Write the audit report entry for this finding.
"""


def write_finding_narrative(
    finding: Finding,
    contracts: list,
    llm: LLMClient,
) -> Finding:
    """Generate description, exploit_narrative, and remediation for a confirmed finding."""
    contract = next((c for c in contracts if c.name == finding.location.contract), None)
    if not contract:
        finding.description = f"Vulnerability detected by {finding.detector}."
        return finding

    prompt = build_report_prompt(finding, contract)
    try:
        result = llm.call_json(REPORT_SYSTEM_PROMPT, prompt)
        finding.description = result.get("description", "")
        finding.exploit_narrative = result.get("exploit_narrative", "")
        finding.remediation = result.get("remediation", "")
    except Exception as e:
        finding.description = f"Vulnerability detected: {finding.title}. LLM narrative unavailable: {e}"

    return finding
