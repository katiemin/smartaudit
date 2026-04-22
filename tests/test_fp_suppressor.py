"""Tests for false positive suppressor cross-validation logic."""
import os
import pytest
from unittest.mock import MagicMock, patch

from smartaudit.models import (
    Finding, Severity, Confidence, FindingSource, CodeLocation, ContractModel
)


REENTRANCY_SOL = os.path.join(
    os.path.dirname(__file__), "fixtures", "vulnerable", "Reentrancy.sol"
)


def _make_finding(detector="reentrancy-eth", severity=Severity.HIGH):
    return Finding(
        id="test_abc123",
        title="Reentrancy (ETH)",
        detector=detector,
        severity=severity,
        confidence=Confidence.UNANALYZED,
        source=FindingSource.SLITHER,
        location=CodeLocation(
            contract="Reentrancy",
            function="withdraw",
            line_start=6,
            line_end=10,
            source_snippet="(bool ok,) = msg.sender.call{value: amount}(\"\");"
        ),
        description="",
        exploit_narrative=None,
        remediation=None,
        corroborated_by=[],
        raw_slither={"description": "Reentrancy in withdraw()"},
    )


def _make_contract():
    return ContractModel(
        name="Reentrancy",
        source_path=REENTRANCY_SOL,
        source_code=open(REENTRANCY_SOL).read(),
        functions=[{
            "name": "withdraw",
            "visibility": "external",
            "modifiers": [],
            "external_calls": ["msg.sender.call{value: amount}(\"\")"],
            "sends_eth": True,
            "reads": ["balances"],
            "writes": ["balances"],
        }],
        state_variables=[{"name": "balances", "type": "mapping", "visibility": "public"}],
        inheritance=[],
        external_calls=[],
        protocol_type=None,
        risk_scores={"withdraw": 0.9},
    )


def test_echidna_corroboration_confirms_finding():
    """Finding with matching Echidna violation → CONFIRMED."""
    from smartaudit.intelligence.fp_suppressor import suppress_false_positives

    finding = _make_finding()
    echidna_results = {
        "tests": [
            {"name": "echidna_balance_invariant", "status": "failed", "transactions": []}
        ]
    }

    results = suppress_false_positives(
        findings=[finding],
        echidna_results=echidna_results,
        foundry_results=None,
        llm_client=None,
        contract_models=[_make_contract()],
        skip_llm=True,
    )

    assert results[0].confidence == Confidence.CONFIRMED
    assert "ECHIDNA" in results[0].corroborated_by


def test_unconfirmed_finding_sent_to_llm():
    """Unconfirmed reentrancy-eth finding with send_to_llm=True calls LLM reanalyzer."""
    from smartaudit.intelligence.fp_suppressor import suppress_false_positives

    finding = _make_finding()
    echidna_results = {"tests": []}  # no violations

    mock_llm = MagicMock()

    with patch("smartaudit.intelligence.fp_suppressor.reanalyze_with_llm") as mock_reanalyze:
        mock_reanalyze.return_value = finding

        suppress_false_positives(
            findings=[finding],
            echidna_results=echidna_results,
            foundry_results=None,
            llm_client=mock_llm,
            contract_models=[_make_contract()],
            skip_llm=False,
        )

        mock_reanalyze.assert_called_once()
        call_args = mock_reanalyze.call_args
        assert call_args[0][0] is finding
        assert call_args[0][1] is mock_llm


def test_info_finding_skipped():
    """INFO severity findings are set to UNANALYZED without further processing."""
    from smartaudit.intelligence.fp_suppressor import suppress_false_positives

    finding = _make_finding(severity=Severity.INFO)
    results = suppress_false_positives(
        findings=[finding],
        echidna_results={},
        foundry_results=None,
        llm_client=None,
        contract_models=[],
        skip_llm=True,
    )
    assert results[0].confidence == Confidence.UNANALYZED


def test_foundry_corroboration():
    """Failing Foundry test with matching keyword → CONFIRMED."""
    from smartaudit.intelligence.fp_suppressor import suppress_false_positives

    finding = _make_finding()
    foundry_results = {
        "tests": {
            "testReentrancyAttack": {"status": "Failure"},
        }
    }

    results = suppress_false_positives(
        findings=[finding],
        echidna_results={"tests": []},
        foundry_results=foundry_results,
        llm_client=None,
        contract_models=[_make_contract()],
        skip_llm=True,
    )

    assert results[0].confidence == Confidence.CONFIRMED
    assert "FOUNDRY" in results[0].corroborated_by
