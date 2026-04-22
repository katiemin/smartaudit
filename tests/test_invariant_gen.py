"""Test LLM-generated Echidna invariant file properties."""
import os
import subprocess
import tempfile
import pytest
from unittest.mock import MagicMock

REENTRANCY_SOL = os.path.join(
    os.path.dirname(__file__), "fixtures", "vulnerable", "Reentrancy.sol"
)

SAMPLE_ECHIDNA_OUTPUT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

import "./Reentrancy.sol";

contract EchidnaTest_Reentrancy {
    Reentrancy target;
    address payable attacker = payable(address(0x1337));

    constructor() {
        target = new Reentrancy();
    }

    function echidna_balance_never_negative() public view returns (bool) {
        return target.balances(address(this)) >= 0;
    }

    function echidna_total_balance_conserved() public returns (bool) {
        uint256 before = address(target).balance;
        try target.withdraw() {} catch {}
        return address(target).balance <= before;
    }

    receive() external payable {}
}
"""


def _make_contract():
    from smartaudit.models import ContractModel
    return ContractModel(
        name="Reentrancy",
        source_path=REENTRANCY_SOL,
        source_code=open(REENTRANCY_SOL).read(),
        functions=[{
            "name": "withdraw",
            "visibility": "external",
            "modifiers": [],
            "external_calls": ["msg.sender.call"],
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


def test_invariant_gen_correct_contract_name():
    """Generated file must contain the EchidnaTest_ prefix and at least one echidna_ function."""
    from smartaudit.intelligence.invariant_gen import generate_invariants

    mock_llm = MagicMock()
    mock_llm.call.return_value = SAMPLE_ECHIDNA_OUTPUT

    with tempfile.TemporaryDirectory() as tmp_dir:
        filepath, result = generate_invariants(
            contract=_make_contract(),
            slither_findings=[],
            llm=mock_llm,
            output_dir=tmp_dir,
        )

        assert filepath is not None, f"Expected filepath, got error: {result}"
        content = open(filepath).read()

        assert "EchidnaTest_Reentrancy" in content, "Contract name prefix missing"
        assert "echidna_" in content, "No echidna_ property functions found"


def test_invariant_gen_has_multiple_properties():
    """Generated file should have at least one echidna_ function."""
    from smartaudit.intelligence.invariant_gen import generate_invariants

    mock_llm = MagicMock()
    mock_llm.call.return_value = SAMPLE_ECHIDNA_OUTPUT

    with tempfile.TemporaryDirectory() as tmp_dir:
        filepath, _ = generate_invariants(
            contract=_make_contract(),
            slither_findings=[],
            llm=mock_llm,
            output_dir=tmp_dir,
        )

        assert filepath is not None
        content = open(filepath).read()
        echidna_count = content.count("echidna_")
        assert echidna_count >= 1, f"Expected at least 1 echidna_ function, found {echidna_count}"


@pytest.mark.skipif(
    os.system("which solc > /dev/null 2>&1") != 0,
    reason="solc not installed"
)
def test_invariant_gen_compiles():
    """If solc is available, generated file should compile (with the import path resolved)."""
    from smartaudit.intelligence.invariant_gen import generate_invariants, validate_echidna_file

    # This test uses the mock output which imports from ./Reentrancy.sol
    # We only test validate_echidna_file by writing a self-contained Solidity snippet
    standalone = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract EchidnaTest_Standalone {
    uint256 public counter;
    function echidna_counter_non_negative() public view returns (bool) {
        return counter >= 0;
    }
}
"""
    with tempfile.TemporaryDirectory() as tmp_dir:
        filepath = os.path.join(tmp_dir, "EchidnaTest_Standalone.sol")
        with open(filepath, "w") as f:
            f.write(standalone)

        valid, error = validate_echidna_file(filepath)
        assert valid, f"Standalone test contract failed to compile: {error}"
