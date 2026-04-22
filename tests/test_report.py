"""Tests for report generation (JSON and Markdown)."""
import json
import os
import tempfile
import pytest
from unittest.mock import MagicMock
from datetime import datetime, timezone

from smartaudit.models import (
    Finding, Severity, Confidence, FindingSource, CodeLocation,
    ContractModel, ScanResult
)


REENTRANCY_SOL = os.path.join(
    os.path.dirname(__file__), "fixtures", "vulnerable", "Reentrancy.sol"
)


def _make_confirmed_finding():
    return Finding(
        id="abc123def456",
        title="Reentrancy (ETH)",
        detector="reentrancy-eth",
        severity=Severity.HIGH,
        confidence=Confidence.CONFIRMED,
        source=FindingSource.MULTI,
        location=CodeLocation(
            contract="Reentrancy",
            function="withdraw",
            line_start=6,
            line_end=10,
            source_snippet="(bool ok,) = msg.sender.call{value: amount}(\"\");",
        ),
        description="The withdraw() function sends ETH before updating state.",
        exploit_narrative="1. Attacker deposits. 2. Attacker calls withdraw(). 3. Reentrant call drains funds.",
        remediation="Update balances[msg.sender] = 0 before the external call.",
        corroborated_by=["ECHIDNA"],
    )


def _make_scan_result(findings):
    return ScanResult(
        scan_id="test_scan_001",
        timestamp=datetime.now(timezone.utc).isoformat(),
        target_path="tests/fixtures/vulnerable/Reentrancy.sol",
        contracts=[],
        findings=findings,
        suppressed_count=0,
        confirmed_count=1,
        tool_versions={"slither": "0.11.0", "echidna": "2.2.3", "foundry": "unknown"},
        duration_seconds=12.5,
        llm_calls_made=2,
    )


def test_report_writer_returns_populated_fields():
    """write_finding_narrative should populate description, exploit_narrative, remediation."""
    from smartaudit.intelligence.report_writer import write_finding_narrative

    mock_llm = MagicMock()
    mock_llm.call_json.return_value = {
        "description": "The withdraw() function is vulnerable to reentrancy.",
        "exploit_narrative": "1. Attacker deploys malicious contract. 2. Calls withdraw. 3. Reentrant call drains funds.",
        "remediation": "Move balance update before external call.",
    }

    contract = ContractModel(
        name="Reentrancy",
        source_path=REENTRANCY_SOL,
        source_code=open(REENTRANCY_SOL).read(),
        functions=[],
        state_variables=[],
        inheritance=[],
        external_calls=[],
        protocol_type=None,
        risk_scores={},
    )

    finding = _make_confirmed_finding()
    finding.description = ""  # reset so we can verify it gets filled
    finding.exploit_narrative = None
    finding.remediation = None

    result = write_finding_narrative(finding, [contract], mock_llm)

    assert result.description, "description should be non-empty"
    assert result.exploit_narrative, "exploit_narrative should be non-empty"
    assert result.remediation, "remediation should be non-empty"


def test_json_report_schema():
    """build_json_report should produce a dict with all required top-level keys."""
    from smartaudit.report.json_reporter import build_json_report

    finding = _make_confirmed_finding()
    scan = _make_scan_result([finding])
    report = build_json_report(scan)

    required_keys = ["scan_id", "timestamp", "target", "summary", "tool_versions",
                     "findings", "suppressed", "duration_seconds", "llm_calls_made"]
    for key in required_keys:
        assert key in report, f"Missing key: {key}"

    summary_keys = ["total_findings", "confirmed", "llm_confirmed", "suppressed_fp",
                    "unanalyzed", "by_severity"]
    for key in summary_keys:
        assert key in report["summary"], f"Missing summary key: {key}"

    assert report["summary"]["total_findings"] == 1
    assert len(report["findings"]) == 1


def test_json_report_serializable():
    """JSON report must be JSON-serializable."""
    from smartaudit.report.json_reporter import build_json_report

    finding = _make_confirmed_finding()
    scan = _make_scan_result([finding])
    report = build_json_report(scan)

    # Should not raise
    serialized = json.dumps(report)
    assert len(serialized) > 0


def test_json_report_written_to_disk():
    """write_json_report should create a valid JSON file."""
    from smartaudit.report.json_reporter import write_json_report

    finding = _make_confirmed_finding()
    scan = _make_scan_result([finding])

    with tempfile.TemporaryDirectory() as tmp_dir:
        path = os.path.join(tmp_dir, "audit-report.json")
        write_json_report(scan, path)
        assert os.path.exists(path)
        with open(path) as f:
            data = json.load(f)
        assert data["scan_id"] == "test_scan_001"


def test_markdown_report_contains_finding():
    """Markdown report should include finding title and severity."""
    from smartaudit.report.markdown_reporter import build_markdown_report

    finding = _make_confirmed_finding()
    scan = _make_scan_result([finding])
    md = build_markdown_report(scan)

    assert "Reentrancy (ETH)" in md
    assert "HIGH" in md
    assert "reentrancy-eth" in md


def test_suppressed_findings_excluded_from_active():
    """Suppressed findings should not appear in the main findings list."""
    from smartaudit.report.json_reporter import build_json_report

    finding = _make_confirmed_finding()
    finding.suppressed = True
    finding.suppression_reason = "LLM determined false positive"
    finding.confidence = Confidence.FP_SUPPRESSED

    scan = _make_scan_result([finding])
    report = build_json_report(scan, include_suppressed=True)

    assert len(report["findings"]) == 0
    assert len(report["suppressed"]) == 1


@pytest.mark.skipif(
    os.system("which slither > /dev/null 2>&1") != 0,
    reason="slither not installed"
)
def test_end_to_end_skip_llm():
    """End-to-end: run smartaudit on Reentrancy.sol with --skip-llm, expect HIGH finding."""
    from smartaudit.orchestrator import run_scan

    with tempfile.TemporaryDirectory() as tmp_dir:
        result = run_scan(
            target=REENTRANCY_SOL,
            output_dir=tmp_dir,
            skip_echidna=True,
            skip_llm=True,
            severity_threshold="LOW",
            output_format="json",
        )

        report_path = os.path.join(tmp_dir, "audit-report.json")
        assert os.path.exists(report_path), "audit-report.json not created"

        with open(report_path) as f:
            report = json.load(f)

        all_findings = report["findings"] + report["suppressed"]
        severities = [f["severity"] for f in all_findings]
        assert "HIGH" in severities, (
            f"Expected at least one HIGH finding in Reentrancy.sol, got: {severities}"
        )
