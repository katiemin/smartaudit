import hashlib
import os
import subprocess
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .config import load_config, get_api_key
from .models import (
    ScanResult, Finding, Severity, Confidence, FindingSource,
    CodeLocation, ContractModel,
)
from .progress import emit
from .tools.slither_runner import run_slither, slither_results_to_findings
from .tools.foundry_runner import run_foundry, get_foundry_version
from .tools.echidna_runner import run_echidna, get_echidna_config_for_risk, get_echidna_version
from .intelligence.llm_client import LLMClient
from .intelligence.invariant_gen import generate_invariants
from .intelligence.fp_suppressor import suppress_false_positives
from .intelligence.report_writer import write_finding_narrative
from .report.json_reporter import write_json_report
from .report.markdown_reporter import write_markdown_report
from .db.history import save_scan


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}

SEVERITY_FROM_STRING = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}


def _get_slither_version() -> Optional[str]:
    try:
        result = subprocess.run(
            ["slither", "--version"],
            capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip() or result.stderr.strip()
    except Exception:
        return None


def _compute_risk_scores(contract: ContractModel) -> dict:
    """Heuristic risk scorer: functions with external calls + state writes score higher."""
    scores = {}
    for f in contract.functions:
        score = 0.0
        if f.get("external_calls"):
            score += 0.4
        if f.get("sends_eth"):
            score += 0.3
        if f.get("writes"):
            score += 0.2
        if f.get("visibility") in ("public", "external"):
            score += 0.1
        scores[f["name"]] = min(score, 1.0)
    return scores


def _filter_by_severity(findings: list[Finding], threshold: Severity) -> list[Finding]:
    threshold_order = SEVERITY_ORDER[threshold]
    return [f for f in findings if SEVERITY_ORDER.get(f.severity, 99) <= threshold_order]


def run_scan(
    target: str,
    output_dir: str = "./audit-output",
    skip_echidna: bool = False,
    skip_llm: bool = False,
    echidna_timeout: int = 120,
    severity_threshold: str = "LOW",
    output_format: str = "both",
):
    start_time = time.time()
    scan_id = uuid.uuid4().hex[:12]
    timestamp = datetime.now(timezone.utc).isoformat()

    emit("STARTED", f"SmartAudit v0.1.0 — target: {target}", {"scan_id": scan_id})

    config = load_config()
    threshold = SEVERITY_FROM_STRING.get(severity_threshold.upper(), Severity.LOW)

    # Set up LLM client if not skipping
    llm_client = None
    if not skip_llm:
        api_key = get_api_key(config)
        if not api_key:
            emit("WARNING", "No ANTHROPIC_API_KEY found — falling back to --skip-llm mode")
            skip_llm = True
        else:
            llm_client = LLMClient(api_key)

    # ── Phase 1: Slither ──────────────────────────────────────────────────────
    emit("PHASE", "Phase 1: Running Slither", {"phase": 1})
    try:
        contract_models, raw_slither = run_slither(target)
    except Exception as e:
        emit("ERROR", f"Slither failed: {e}")
        raise SystemExit(1)

    # Compute risk scores for each contract
    for contract in contract_models:
        contract.risk_scores = _compute_risk_scores(contract)

    findings = slither_results_to_findings(raw_slither, target)
    findings = _filter_by_severity(findings, threshold)

    for f in findings:
        emit("FINDING", f"Slither: {f.detector} in {f.location.function or f.location.contract}()",
             {"severity": f.severity.value, "detector": f.detector})

    emit("PHASE", f"Phase 1 complete: {len(findings)} findings from Slither",
         {"phase": 1, "count": len(findings)})

    # ── Phase 2: Generate Echidna properties (via LLM) ───────────────────────
    echidna_results = {}
    tmp_dir = None

    if not skip_echidna:
        emit("PHASE", "Phase 2: Generating Echidna properties", {"phase": 2})
        tmp_dir = tempfile.mkdtemp(prefix="smartaudit_echidna_")

        if not skip_llm and llm_client:
            for contract in contract_models:
                emit("PHASE", f"  Generating invariants for {contract.name}", {})
                property_path, result = generate_invariants(
                    contract, raw_slither, llm_client, tmp_dir
                )
                if not property_path:
                    emit("WARNING", f"  Failed to generate invariants for {contract.name}: {result}")

        # ── Phase 3: Run Echidna ──────────────────────────────────────────────
        emit("PHASE", f"Phase 3: Running Echidna ({echidna_timeout}s budget)", {"phase": 3})

        for contract in contract_models:
            property_path = os.path.join(tmp_dir, f"EchidnaTest_{contract.name}.sol")
            if not os.path.exists(property_path):
                continue

            max_risk = max(contract.risk_scores.values(), default=0.5)
            echidna_config = get_echidna_config_for_risk(max_risk, {
                "test_contract_name": f"EchidnaTest_{contract.name}",
            })
            echidna_config["timeout"] = echidna_timeout

            result = run_echidna(
                contract_path=target,
                property_file_path=property_path,
                config=echidna_config,
                timeout_seconds=echidna_timeout,
            )
            if result.get("error"):
                emit("WARNING", f"Echidna error for {contract.name}: {result['error'][:100]}")
            else:
                echidna_results.update(result)
                failed = sum(1 for t in result.get("tests", []) if t.get("status") == "failed")
                emit("PHASE", f"Echidna complete for {contract.name}: {failed} property violations", {})

    # ── Phase 3b: Foundry ─────────────────────────────────────────────────────
    project_root = str(Path(target).parent)
    foundry_results = None
    if not skip_echidna:
        emit("PHASE", "Phase 3: Running Foundry tests (if present)", {"phase": 3})
        foundry_results = run_foundry(project_root)
        if foundry_results is None:
            emit("PHASE", "No foundry.toml found — skipping Foundry", {})
        elif foundry_results.get("error"):
            emit("WARNING", f"Foundry error: {foundry_results['error'][:100]}")

    # ── Phase 4: Cross-validate findings ──────────────────────────────────────
    emit("PHASE", "Phase 4: Cross-validating findings", {"phase": 4})
    findings = suppress_false_positives(
        findings=findings,
        echidna_results=echidna_results,
        foundry_results=foundry_results,
        llm_client=llm_client,
        contract_models=contract_models,
        skip_llm=skip_llm,
    )

    for f in findings:
        if f.confidence == Confidence.CONFIRMED:
            emit("FINDING", f"CONFIRMED: {f.detector} corroborated by {'+'.join(f.corroborated_by)}",
                 {"id": f.id, "confidence": f.confidence.value})
        elif f.confidence == Confidence.FP_SUPPRESSED:
            emit("FINDING", f"SUPPRESSED: {f.detector} marked as false positive",
                 {"id": f.id, "confidence": f.confidence.value})

    # ── Phase 5: LLM re-analysis narrative ────────────────────────────────────
    active_findings = [f for f in findings if not f.suppressed]
    needs_narrative = [
        f for f in active_findings
        if f.confidence in (Confidence.CONFIRMED, Confidence.LLM_CONFIRMED, Confidence.LIKELY)
        and f.severity != Severity.INFO
    ]

    if not skip_llm and llm_client and needs_narrative:
        emit("PHASE", f"Phase 5: Writing narratives for {len(needs_narrative)} findings", {"phase": 5})
        for f in needs_narrative:
            try:
                write_finding_narrative(f, contract_models, llm_client)
            except Exception as e:
                emit("WARNING", f"Narrative generation failed for {f.id}: {e}")

    # ── Phase 6: Assemble and write reports ────────────────────────────────────
    emit("PHASE", "Phase 6: Writing audit report", {"phase": 6})

    os.makedirs(output_dir, exist_ok=True)

    suppressed_count = sum(1 for f in findings if f.suppressed)
    confirmed_count = sum(
        1 for f in findings
        if f.confidence in (Confidence.CONFIRMED, Confidence.LLM_CONFIRMED)
    )

    tool_versions = {
        "slither": _get_slither_version() or "unknown",
        "echidna": get_echidna_version() or "unknown",
        "foundry": get_foundry_version(project_root) or "unknown",
    }

    duration = time.time() - start_time
    llm_calls = llm_client.calls_made if llm_client else 0

    scan_result = ScanResult(
        scan_id=scan_id,
        timestamp=timestamp,
        target_path=target,
        contracts=contract_models,
        findings=findings,
        suppressed_count=suppressed_count,
        confirmed_count=confirmed_count,
        tool_versions=tool_versions,
        duration_seconds=round(duration, 2),
        llm_calls_made=llm_calls,
    )

    json_path = os.path.join(output_dir, "audit-report.json")
    md_path = os.path.join(output_dir, "audit-report.md")

    report_json = None
    if output_format in ("json", "both"):
        include_suppressed = config.get("output", {}).get("include_suppressed", True)
        report_json = write_json_report(scan_result, json_path, include_suppressed)
        emit("PHASE", f"JSON report written to {json_path}", {})

    if output_format in ("markdown", "both"):
        write_markdown_report(scan_result, md_path)
        emit("PHASE", f"Markdown report written to {md_path}", {})

    # Save to history
    if report_json:
        try:
            save_scan(report_json)
        except Exception as e:
            emit("WARNING", f"Could not save to history DB: {e}")

    unanalyzed = sum(1 for f in active_findings if f.confidence == Confidence.UNANALYZED)
    emit(
        "COMPLETE",
        f"Done. {confirmed_count} confirmed, {suppressed_count} suppressed, {unanalyzed} unanalyzed",
        {"output": output_dir, "scan_id": scan_id}
    )

    return scan_result
