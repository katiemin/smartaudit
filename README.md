# SmartAudit

**AI-powered smart contract audit intelligence layer.**

SmartAudit chains Slither, Echidna, Foundry, and Claude into a single pipeline that finds Solidity vulnerabilities, validates them with fuzzing, suppresses false positives with an LLM second-opinion, and writes a publishable audit report — all from one command.

```bash
smartaudit ./contracts/MyToken.sol
```

---

## Why this exists

Running Slither alone gives you a wall of findings, most of which are false positives. Running Echidna alone requires you to write property tests by hand. Running both and reconciling them by eye is what auditors already do — slowly, expensively, and inconsistently.

SmartAudit automates that reconciliation:

- **Slither** flags everything it can pattern-match.
- **Claude** writes Echidna properties tailored to each contract and re-reads suspicious findings to decide if they're real.
- **Echidna** and **Foundry** try to break those properties with millions of fuzzed transactions.
- A finding is only marked `CONFIRMED` when at least two independent tools agree; everything else is downgraded, suppressed, or flagged for human review.

The output is a Markdown + JSON report you can hand to a developer, plus a local SQLite history of every scan you've ever run.

---

## How it works

```
                ┌───────────────┐
  Solidity ───▶ │   Slither     │ ──▶ raw findings + contract model
                └───────────────┘
                        │
                        ▼
                ┌───────────────┐
                │  Risk scorer  │ ──▶ per-function risk 0.0–1.0
                └───────────────┘
                        │
                        ▼
                ┌───────────────┐
                │ Claude writes │ ──▶ EchidnaTest_<Contract>.sol
                │  invariants   │     (validated with solc)
                └───────────────┘
                        │
                        ▼
                ┌───────────────┐
                │ Echidna +     │ ──▶ counterexamples
                │ Foundry fuzz  │     (test budget scales with risk)
                └───────────────┘
                        │
                        ▼
                ┌───────────────┐
                │ Cross-validate│ ──▶ CONFIRMED / LIKELY / FP_SUPPRESSED
                │ + Claude FP   │
                │ re-analysis   │
                └───────────────┘
                        │
                        ▼
                ┌───────────────┐
                │ Claude writes │ ──▶ description, exploit narrative,
                │ narratives    │     remediation diff
                └───────────────┘
                        │
                        ▼
                  audit-report.md
                  audit-report.json
                  ~/.smartaudit/history.db
```

Each finding lands in one of five confidence tiers:

| Confidence | Meaning |
|---|---|
| `CONFIRMED` | Echidna or Foundry produced a counterexample |
| `LLM_CONFIRMED` | Claude's second-pass review judged it a real issue |
| `LIKELY` | Slither flagged it; nothing corroborated, nothing suppressed |
| `FP_SUPPRESSED` | Claude judged it a false positive (with reasoning) |
| `UNANALYZED` | Below the configured severity threshold |

---

## Quick start (Docker)

The easiest path — all the external binaries (Slither, Echidna, Foundry) come pre-installed.

```bash
git clone https://github.com/katiemin/smartaudit.git
cd smartaudit

# 1. Set your Anthropic API key
cp .env.example .env
# Edit .env and paste your key

# 2. Drop the contracts you want to audit into ./contracts/

# 3. Run
docker compose up
```

Reports land in `./audit-output/`.

## Quick start (local install)

You'll need Python 3.11+ and the external analyzers on your `PATH`.

```bash
# Core tool
pip install -e .

# External analyzers
pip install slither-analyzer
curl -L https://foundry.paradigm.xyz | bash && foundryup
# Echidna: download a release binary from https://github.com/crytic/echidna/releases

# Auth
export ANTHROPIC_API_KEY=sk-ant-...

# Run
smartaudit ./contracts/MyToken.sol
```

---

## Usage

```
smartaudit TARGET [OPTIONS]

  TARGET  Path to a .sol file or directory containing Solidity contracts

Options:
  --output-dir TEXT             Output directory  [default: ./audit-output]
  --skip-echidna                Skip Echidna fuzzing (faster, less thorough)
  --skip-llm                    Skip all LLM calls (offline mode — Slither only)
  --timeout INT                 Echidna timeout per contract, seconds  [default: 120]
  --severity-threshold [CRITICAL|HIGH|MEDIUM|LOW|INFO]
                                Minimum severity to include  [default: LOW]
  --format [json|markdown|both] Output format  [default: both]
  --version
  --help
```

### Common patterns

Fast pre-commit scan, no fuzzing, high-severity only:

```bash
smartaudit ./src --skip-echidna --severity-threshold HIGH
```

Offline mode — no API calls, no LLM, just Slither + report:

```bash
smartaudit ./src --skip-llm
```

Deep audit on a single file with extended Echidna budget:

```bash
smartaudit ./src/Vault.sol --timeout 300
```

---

## What you get

A Markdown report with one section per finding, ordered by severity:

````markdown
## [HIGH] Reentrancy (ETH)
**Detector:** reentrancy-eth  |  **Confidence:** CONFIRMED (Echidna/Foundry)
**Location:** `Vault::withdraw` line 42

### Description
The withdraw function makes an external call before updating user balance,
allowing a malicious recipient contract to re-enter and drain funds.

### Vulnerable Code
```solidity
function withdraw(uint256 amount) external {
    require(balances[msg.sender] >= amount);
    (bool ok,) = msg.sender.call{value: amount}("");
    balances[msg.sender] -= amount;  // state update AFTER external call
}
```

### Echidna Counterexample
[transaction sequence that drained 100 ETH]

### Exploit Scenario
1. Attacker deploys a contract with a malicious `receive()` function...

### Remediation
Move `balances[msg.sender] -= amount` before the external call,
or add the `nonReentrant` modifier from OpenZeppelin's `ReentrancyGuard`.

**Corroborated by:** ECHIDNA
````

Plus a `audit-report.json` with the same data structured for tooling, and an entry in `~/.smartaudit/history.db` (SQLite) so you can diff scans over time.

---

## Detectors with deep corroboration

These detectors get the full cross-validation + LLM re-analysis treatment. Other Slither detectors are reported as-is at `LIKELY` confidence.

| Detector | Echidna keyword | LLM re-analysis |
|---|---|---|
| `reentrancy-eth` | `balance` | yes |
| `reentrancy-no-eth` | `reentrancy` | yes |
| `unprotected-upgrade` | `upgrade` | yes |
| `suicidal` | `selfdestruct` | no |
| `controlled-delegatecall` | `delegatecall` | yes |
| `arbitrary-send-eth` | `send` | yes |
| `tx-origin` | `origin` | no |
| `unchecked-transfer` | `transfer` | yes |
| `weak-prng` | `random` | no |
| `integer-overflow` | `overflow` | yes |

Adding more is a few lines in `smartaudit/intelligence/fp_suppressor.py`.

---

## Configuration

A YAML config is created at `~/.smartaudit/config.yaml` on first run:

```yaml
llm:
  provider: anthropic
  model: claude-sonnet-4-20250514
  max_tokens: 4096
echidna:
  default_test_limit: 10000
  default_timeout: 120
  high_risk_test_limit: 50000
  high_risk_timeout: 180
slither:
  exclude_informational: false
  exclude_optimization: true
output:
  default_format: both
  include_suppressed: true
```

The Echidna budget is tuned per-contract by the risk scorer — high-risk contracts (functions with external calls + state writes + ETH transfers) get the larger limits automatically.

---

## Project structure

```
smartaudit/
├── cli.py                         # Click entrypoint
├── orchestrator.py                # Phase pipeline
├── config.py                      # YAML config + API key loading
├── models.py                      # ScanResult, Finding, Severity, Confidence
├── progress.py                    # Structured JSON event stream
├── tools/
│   ├── slither_runner.py          # Slither Python API wrapper
│   ├── echidna_runner.py          # Echidna subprocess + risk-tuned config
│   └── foundry_runner.py          # forge test --json wrapper
├── intelligence/
│   ├── llm_client.py              # Anthropic client
│   ├── invariant_gen.py           # Generate Echidna properties
│   ├── fp_suppressor.py           # Cross-validation logic
│   ├── fp_reanalyzer.py           # LLM second-opinion on FPs
│   └── report_writer.py           # LLM-written narratives
├── report/
│   ├── markdown_reporter.py
│   └── json_reporter.py
└── db/
    └── history.py                 # SQLite scan history

tests/
├── test_slither_runner.py
├── test_invariant_gen.py
├── test_fp_suppressor.py
├── test_report.py
└── fixtures/
    ├── safe/SafeERC20.sol
    └── vulnerable/                # Reentrancy, IntegerOverflow, TxOrigin, etc.
```

---

## Development

```bash
pip install -e .
pip install pytest
pytest
```

The test fixtures in `tests/fixtures/vulnerable/` are useful targets for ad-hoc runs:

```bash
smartaudit tests/fixtures/vulnerable/Reentrancy.sol --skip-llm
```

### Contributing

Issues and PRs welcome. A few easy starting points:

- Add a new detector to `DETECTOR_CORROBORATION_MAP` in `intelligence/fp_suppressor.py`
- Improve the risk scorer in `orchestrator._compute_risk_scores`
- Add Slither detector titles to `_detector_to_title` in `tools/slither_runner.py`
- Write a new vulnerable fixture for the test corpus

Please run `pytest` before submitting.

---

## Status

Version 0.1.0 — early but usable. Expect rough edges, especially around Echidna property generation for unusual contract patterns. Feedback on real-world contracts is the most valuable thing you can contribute right now.

## License

TBD — add a `LICENSE` file before tagging a v1.

---

*SmartAudit is built on the work of the [Trail of Bits](https://github.com/crytic) team (Slither, Echidna), the [Foundry](https://github.com/foundry-rs/foundry) project, and Anthropic's Claude.*
