import hashlib
import os
from typing import Optional

from ..models import ContractModel, Finding, FindingSource, Severity, Confidence, CodeLocation


SEVERITY_MAP = {
    "High": Severity.HIGH,
    "Medium": Severity.MEDIUM,
    "Low": Severity.LOW,
    "Informational": Severity.INFO,
    "Optimization": Severity.INFO,
}


def run_slither(contract_path: str) -> tuple[list[ContractModel], list[dict]]:
    """
    Run Slither via Python API.
    Returns (contract_models, raw_findings).
    """
    from slither import Slither

    sl = Slither(contract_path)

    source_code = open(contract_path).read()

    contract_models = []
    for contract in sl.contracts:
        functions_data = []
        all_external_calls = []
        for f in contract.functions:
            # high_level_calls: list of (Contract, Function) or (Contract, str)
            # low_level_calls: list of (Variable, str) for .call()/.send()/.transfer()
            high_calls = [
                f"{c.name}.{fn.name if hasattr(fn, 'name') else fn}"
                for c, fn in (f.high_level_calls or [])
            ]
            low_calls = [
                str(call.destination) for call in (f.low_level_calls or [])
            ]
            ext_calls = high_calls + low_calls
            func_data = {
                "name": f.name,
                "visibility": str(f.visibility),
                "modifiers": [m.name for m in f.modifiers],
                "external_calls": ext_calls,
                "sends_eth": f.can_send_eth,
                "reads": [str(v) for v in f.state_variables_read],
                "writes": [str(v) for v in f.state_variables_written],
            }
            functions_data.append(func_data)
            if ext_calls:
                all_external_calls.extend([{"function": f.name, "call": c} for c in ext_calls])

        model = ContractModel(
            name=contract.name,
            source_path=contract_path,
            source_code=source_code,
            functions=functions_data,
            state_variables=[{
                "name": v.name,
                "type": str(v.type),
                "visibility": str(v.visibility),
            } for v in contract.state_variables],
            inheritance=[c.name for c in contract.inheritance],
            external_calls=all_external_calls,
            protocol_type=None,
            risk_scores={},
        )
        contract_models.append(model)

    # Register and run all available detectors
    import inspect
    from slither.detectors import all_detectors as _all_detectors
    from slither.detectors.abstract_detector import AbstractDetector

    detector_classes = [
        obj for _, obj in inspect.getmembers(_all_detectors, inspect.isclass)
        if issubclass(obj, AbstractDetector) and obj is not AbstractDetector
    ]
    for cls in detector_classes:
        try:
            sl.register_detector(cls)
        except Exception:
            pass

    # run_detectors returns list[list[dict]] — flatten to list[dict]
    results = []
    for detector_results in sl.run_detectors():
        if detector_results:
            results.extend(detector_results)

    return contract_models, results


def slither_results_to_findings(raw_results: list[dict], contract_path: str) -> list[Finding]:
    """Convert raw Slither detector results to Finding objects."""
    findings = []
    source_code = open(contract_path).read()
    source_lines = source_code.splitlines()

    for raw in raw_results:
        detector = raw.get("check", "unknown")
        impact = raw.get("impact", "Informational")
        severity = SEVERITY_MAP.get(impact, Severity.INFO)
        description_text = raw.get("description", "")

        # Extract location from elements
        elements = raw.get("elements", [])
        contract_name = "Unknown"
        function_name = None
        line_start = 0
        line_end = 0

        for elem in elements:
            if elem.get("type") == "contract":
                contract_name = elem.get("name", contract_name)
            elif elem.get("type") == "function":
                function_name = elem.get("name")
                src = elem.get("source_mapping", {})
                line_start = src.get("lines", [0])[0] if src.get("lines") else 0
                line_end = src.get("lines", [0])[-1] if src.get("lines") else 0
                if not contract_name or contract_name == "Unknown":
                    contract_name = elem.get("type_specific_fields", {}).get("parent", {}).get("name", "Unknown")
                break

        if line_start == 0 and elements:
            src = elements[0].get("source_mapping", {})
            line_start = src.get("lines", [0])[0] if src.get("lines") else 0
            line_end = src.get("lines", [0])[-1] if src.get("lines") else 0

        # Extract source snippet (5 lines of context)
        snippet_start = max(0, line_start - 3)
        snippet_end = min(len(source_lines), line_end + 3)
        source_snippet = "\n".join(source_lines[snippet_start:snippet_end])

        finding_id = hashlib.sha256(
            f"{detector}:{contract_name}:{line_start}".encode()
        ).hexdigest()[:16]

        title = _detector_to_title(detector)

        finding = Finding(
            id=finding_id,
            title=title,
            detector=detector,
            severity=severity,
            confidence=Confidence.UNANALYZED,
            source=FindingSource.SLITHER,
            location=CodeLocation(
                contract=contract_name,
                function=function_name,
                line_start=line_start,
                line_end=line_end,
                source_snippet=source_snippet,
            ),
            description="",
            exploit_narrative=None,
            remediation=None,
            corroborated_by=[],
            raw_slither=raw,
        )
        findings.append(finding)

    return findings


def _detector_to_title(detector: str) -> str:
    titles = {
        "reentrancy-eth": "Reentrancy (ETH)",
        "reentrancy-no-eth": "Reentrancy (no ETH)",
        "unprotected-upgrade": "Unprotected Upgrade",
        "suicidal": "Unprotected Selfdestruct",
        "controlled-delegatecall": "Controlled Delegatecall",
        "arbitrary-send-eth": "Arbitrary ETH Send",
        "tx-origin": "tx.origin Authentication",
        "unchecked-transfer": "Unchecked Transfer Return Value",
        "weak-prng": "Weak PRNG",
        "integer-overflow": "Integer Overflow/Underflow",
        "divide-before-multiply": "Divide Before Multiply",
        "tautology": "Tautological Condition",
        "boolean-equality": "Boolean Equality Check",
        "shadowing-abstract": "Shadowing Abstract",
        "shadowing-state": "State Variable Shadowing",
        "locked-ether": "Locked Ether",
        "events-maths": "Missing Events for Arithmetic",
        "events-access": "Missing Events for Access Control",
        "low-level-calls": "Low-Level Calls",
        "missing-zero-check": "Missing Zero-Address Check",
        "calls-loop": "Calls Inside Loop",
    }
    return titles.get(detector, detector.replace("-", " ").title())
