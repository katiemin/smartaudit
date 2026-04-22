from dataclasses import dataclass, field
from typing import Optional, List
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(str, Enum):
    CONFIRMED = "CONFIRMED"
    LLM_CONFIRMED = "LLM_CONFIRMED"
    LIKELY = "LIKELY"
    FP_SUPPRESSED = "FP_SUPPRESSED"
    UNANALYZED = "UNANALYZED"


class FindingSource(str, Enum):
    SLITHER = "SLITHER"
    ECHIDNA = "ECHIDNA"
    FOUNDRY = "FOUNDRY"
    LLM = "LLM"
    MULTI = "MULTI"


@dataclass
class CodeLocation:
    contract: str
    function: Optional[str]
    line_start: int
    line_end: int
    source_snippet: str


@dataclass
class CounterExample:
    transactions: List[dict]
    property_violated: str
    raw_output: str


@dataclass
class Finding:
    id: str
    title: str
    detector: str
    severity: Severity
    confidence: Confidence
    source: FindingSource
    location: CodeLocation
    description: str
    exploit_narrative: Optional[str]
    remediation: Optional[str]
    corroborated_by: List[str] = field(default_factory=list)
    counter_example: Optional[CounterExample] = None
    raw_slither: Optional[dict] = None
    suppressed: bool = False
    suppression_reason: Optional[str] = None


@dataclass
class ContractModel:
    name: str
    source_path: str
    source_code: str
    functions: List[dict]
    state_variables: List[dict]
    inheritance: List[str]
    external_calls: List[dict]
    protocol_type: Optional[str]
    risk_scores: dict


@dataclass
class ScanResult:
    scan_id: str
    timestamp: str
    target_path: str
    contracts: List[ContractModel]
    findings: List[Finding]
    suppressed_count: int
    confirmed_count: int
    tool_versions: dict
    duration_seconds: float
    llm_calls_made: int
