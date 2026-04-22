import dataclasses
import json
from enum import Enum
from typing import Any

from ..models import ScanResult, Finding, Confidence, Severity


def _serialize(obj: Any) -> Any:
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {k: _serialize(v) for k, v in dataclasses.asdict(obj).items()}
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, list):
        return [_serialize(i) for i in obj]
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    return obj


def build_json_report(result: ScanResult, include_suppressed: bool = True) -> dict:
    active = [f for f in result.findings if not f.suppressed]
    suppressed = [f for f in result.findings if f.suppressed]

    by_severity = {s.value: 0 for s in Severity}
    for f in active:
        by_severity[f.severity.value] = by_severity.get(f.severity.value, 0) + 1

    confirmed_count = sum(
        1 for f in active
        if f.confidence in (Confidence.CONFIRMED, Confidence.LLM_CONFIRMED)
    )

    report = {
        "scan_id": result.scan_id,
        "timestamp": result.timestamp,
        "target": result.target_path,
        "summary": {
            "total_findings": len(active),
            "confirmed": sum(1 for f in active if f.confidence == Confidence.CONFIRMED),
            "llm_confirmed": sum(1 for f in active if f.confidence == Confidence.LLM_CONFIRMED),
            "suppressed_fp": len(suppressed),
            "unanalyzed": sum(1 for f in active if f.confidence == Confidence.UNANALYZED),
            "by_severity": by_severity,
        },
        "tool_versions": result.tool_versions,
        "findings": [_serialize(f) for f in active],
        "suppressed": [_serialize(f) for f in suppressed] if include_suppressed else [],
        "duration_seconds": result.duration_seconds,
        "llm_calls_made": result.llm_calls_made,
    }
    return report


def write_json_report(result: ScanResult, output_path: str, include_suppressed: bool = True):
    report = build_json_report(result, include_suppressed)
    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)
    return report
