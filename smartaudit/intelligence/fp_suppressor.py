from typing import Optional

from ..models import Finding, Severity, Confidence, FindingSource, CounterExample
from .llm_client import LLMClient
from .fp_reanalyzer import reanalyze_with_llm


DETECTOR_CORROBORATION_MAP = {
    "reentrancy-eth": {
        "echidna_keyword": "balance",
        "foundry_keyword": "reentrancy",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "reentrancy-no-eth": {
        "echidna_keyword": "reentrancy",
        "foundry_keyword": "reentrancy",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "unprotected-upgrade": {
        "echidna_keyword": "upgrade",
        "foundry_keyword": "upgrade",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "suicidal": {
        "echidna_keyword": "selfdestruct",
        "foundry_keyword": "selfdestruct",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": False,
    },
    "controlled-delegatecall": {
        "echidna_keyword": "delegatecall",
        "foundry_keyword": "delegatecall",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "arbitrary-send-eth": {
        "echidna_keyword": "send",
        "foundry_keyword": "arbitrary",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "tx-origin": {
        "echidna_keyword": "origin",
        "foundry_keyword": "txOrigin",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": False,
    },
    "unchecked-transfer": {
        "echidna_keyword": "transfer",
        "foundry_keyword": "transfer",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "weak-prng": {
        "echidna_keyword": "random",
        "foundry_keyword": "prng",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": False,
    },
    "integer-overflow": {
        "echidna_keyword": "overflow",
        "foundry_keyword": "overflow",
        "confidence_if_unconfirmed": Confidence.LIKELY,
        "send_to_llm": True,
    },
    "_default": {
        "echidna_keyword": None,
        "foundry_keyword": None,
        "confidence_if_unconfirmed": Confidence.UNANALYZED,
        "send_to_llm": False,
    },
}


def suppress_false_positives(
    findings: list[Finding],
    echidna_results: dict,
    foundry_results: Optional[dict],
    llm_client: Optional[LLMClient],
    contract_models: list,
    skip_llm: bool = False,
) -> list[Finding]:
    """
    Cross-validate each finding against Echidna/Foundry, then LLM re-analyze unconfirmed ones.
    """
    for finding in findings:
        if finding.severity == Severity.INFO:
            finding.confidence = Confidence.UNANALYZED
            continue

        mapping = DETECTOR_CORROBORATION_MAP.get(
            finding.detector,
            DETECTOR_CORROBORATION_MAP["_default"]
        )

        corroborated = False

        # Check Echidna output for corroboration
        if echidna_results and mapping["echidna_keyword"] and not echidna_results.get("error"):
            violations = echidna_results.get("tests", [])
            for v in violations:
                if (
                    v.get("status") == "failed"
                    and mapping["echidna_keyword"].lower() in v.get("name", "").lower()
                ):
                    corroborated = True
                    finding.corroborated_by.append("ECHIDNA")
                    if v.get("transactions"):
                        finding.counter_example = CounterExample(
                            transactions=v["transactions"],
                            property_violated=v["name"],
                            raw_output=str(v)
                        )
                    break

        # Check Foundry output for corroboration
        if foundry_results and mapping["foundry_keyword"] and not corroborated:
            if not foundry_results.get("error"):
                tests = foundry_results.get("tests", {})
                for test_name, result in tests.items():
                    if (
                        result.get("status") == "Failure"
                        and mapping["foundry_keyword"].lower() in test_name.lower()
                    ):
                        corroborated = True
                        finding.corroborated_by.append("FOUNDRY")
                        break

        if corroborated:
            finding.confidence = Confidence.CONFIRMED
            finding.source = FindingSource.MULTI
        elif mapping["send_to_llm"] and not skip_llm and llm_client is not None:
            finding = reanalyze_with_llm(finding, llm_client, contract_models)
        else:
            finding.confidence = mapping["confidence_if_unconfirmed"]

    return findings
