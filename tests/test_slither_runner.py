"""Test that Slither correctly detects reentrancy in the vulnerable fixture."""
import os
import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), "fixtures", "vulnerable")
REENTRANCY_SOL = os.path.join(FIXTURES_DIR, "Reentrancy.sol")


@pytest.mark.skipif(
    not os.path.exists("/usr/bin/slither") and
    os.system("which slither > /dev/null 2>&1") != 0,
    reason="slither not installed"
)
def test_reentrancy_detected():
    from smartaudit.tools.slither_runner import run_slither, slither_results_to_findings
    from smartaudit.models import Severity

    contract_models, raw_findings = run_slither(REENTRANCY_SOL)
    findings = slither_results_to_findings(raw_findings, REENTRANCY_SOL)

    detectors = [f.detector for f in findings]
    severities = [f.severity for f in findings]

    assert any("reentrancy" in d for d in detectors), (
        f"Expected reentrancy detector to fire, got: {detectors}"
    )
    reentrancy_findings = [f for f in findings if "reentrancy" in f.detector]
    assert any(f.severity == Severity.HIGH for f in reentrancy_findings), (
        f"Expected HIGH severity reentrancy finding"
    )


def test_slither_results_to_findings_structure():
    """Unit test for the converter with a synthetic raw result."""
    from smartaudit.tools.slither_runner import slither_results_to_findings
    from smartaudit.models import Severity, FindingSource

    # Synthetic raw Slither output
    raw = [{
        "check": "reentrancy-eth",
        "impact": "High",
        "confidence": "Medium",
        "description": "Reentrancy in Reentrancy.withdraw()",
        "elements": [
            {
                "type": "function",
                "name": "withdraw",
                "source_mapping": {"lines": [6, 7, 8, 9, 10]},
                "type_specific_fields": {
                    "parent": {"name": "Reentrancy"}
                }
            }
        ]
    }]

    findings = slither_results_to_findings(raw, REENTRANCY_SOL)
    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "reentrancy-eth"
    assert f.severity == Severity.HIGH
    assert f.source == FindingSource.SLITHER
    assert f.location.function == "withdraw"
    assert f.id  # should be a non-empty hash
