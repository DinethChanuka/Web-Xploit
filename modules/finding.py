"""
Finding model — structured vulnerability result with confidence scoring.
Every attack module should return / accumulate FindingResult objects.
"""
from __future__ import annotations

import datetime
import enum
from dataclasses import dataclass, field
from typing import Any


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class VerificationStatus(str, enum.Enum):
    DETECTED      = "DETECTED"       # Indicator observed but not independently confirmed
    VERIFIED      = "VERIFIED"       # Independently confirmed with multiple evidence points
    UNVERIFIED    = "UNVERIFIED"     # Probe sent; inconclusive or ambiguous response
    FALSE_POSITIVE = "FALSE_POSITIVE"  # Initially detected but disproved by control test
    NOT_VULNERABLE = "NOT_VULNERABLE"  # Tested; target confirmed not vulnerable
    ERROR         = "ERROR"          # Module error; could not determine result


class ConfidenceLevel(str, enum.Enum):
    LOW       = "LOW"        # 0.0 – 0.39  : weak signal, many potential FPs
    MEDIUM    = "MEDIUM"     # 0.40 – 0.69 : moderate evidence
    HIGH      = "HIGH"       # 0.70 – 0.89 : strong evidence
    CONFIRMED = "CONFIRMED"  # 0.90 – 1.0  : multiple independent proofs


class Severity(str, enum.Enum):
    INFORMATIONAL = "INFORMATIONAL"
    LOW           = "LOW"
    MEDIUM        = "MEDIUM"
    HIGH          = "HIGH"
    CRITICAL      = "CRITICAL"


# ---------------------------------------------------------------------------
# Evidence bundle
# ---------------------------------------------------------------------------

@dataclass
class EvidenceItem:
    technique: str           # e.g. "error_based", "union_canary", "time_delay"
    description: str         # human-readable explanation
    payload: str             # the probe / payload used
    response_snippet: str    # relevant excerpt from response (never full body)
    response_status: int = 0
    response_size: int = 0
    elapsed_ms: float = 0.0  # round-trip time in milliseconds


@dataclass
class EvidenceBundle:
    items: list[EvidenceItem] = field(default_factory=list)

    def add(self, item: EvidenceItem) -> None:
        self.items.append(item)

    def summary(self) -> str:
        return "; ".join(
            f"[{e.technique}] {e.description[:80]}" for e in self.items
        )

    def to_dict(self) -> list[dict]:
        return [
            {
                "technique": e.technique,
                "description": e.description,
                "payload": e.payload,
                "response_snippet": e.response_snippet,
                "response_status": e.response_status,
                "response_size": e.response_size,
                "elapsed_ms": e.elapsed_ms,
            }
            for e in self.items
        ]


# ---------------------------------------------------------------------------
# Finding result
# ---------------------------------------------------------------------------

@dataclass
class FindingResult:
    # What was found
    vuln_name: str
    endpoint: str
    parameter: str = ""
    technique: str = ""

    # Confidence
    confidence: float = 0.0          # 0.0 → 1.0
    confidence_level: ConfidenceLevel = ConfidenceLevel.LOW
    verification_status: VerificationStatus = VerificationStatus.UNVERIFIED

    # Severity
    severity: Severity = Severity.MEDIUM

    # Evidence
    evidence: EvidenceBundle = field(default_factory=EvidenceBundle)

    # Meta
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().isoformat())
    request_count: int = 0
    remediation: str = ""

    # Extra context
    extras: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------------ helpers

    def set_confidence(self, score: float) -> None:
        """Set confidence score and auto-derive the level."""
        self.confidence = max(0.0, min(1.0, score))
        if self.confidence >= 0.90:
            self.confidence_level = ConfidenceLevel.CONFIRMED
        elif self.confidence >= 0.70:
            self.confidence_level = ConfidenceLevel.HIGH
        elif self.confidence >= 0.40:
            self.confidence_level = ConfidenceLevel.MEDIUM
        else:
            self.confidence_level = ConfidenceLevel.LOW

    def add_evidence(self, **kwargs) -> None:
        """Convenience wrapper to add an EvidenceItem."""
        self.evidence.add(EvidenceItem(**kwargs))
        self.request_count += 1

    def is_actionable(self) -> bool:
        """True when finding is worth reporting (not unverified noise)."""
        return self.verification_status in (
            VerificationStatus.DETECTED,
            VerificationStatus.VERIFIED,
        )

    def to_dict(self) -> dict:
        return {
            "vuln_name": self.vuln_name,
            "endpoint": self.endpoint,
            "parameter": self.parameter,
            "technique": self.technique,
            "confidence": round(self.confidence, 3),
            "confidence_level": self.confidence_level.value,
            "verification_status": self.verification_status.value,
            "severity": self.severity.value,
            "evidence": self.evidence.to_dict(),
            "timestamp": self.timestamp,
            "request_count": self.request_count,
            "remediation": self.remediation,
            "extras": self.extras,
        }

    def __str__(self) -> str:
        return (
            f"[{self.verification_status.value}][{self.severity.value}] "
            f"{self.vuln_name} @ {self.endpoint}"
            f" (param={self.parameter}, confidence={self.confidence:.0%})"
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_finding(
    vuln_name: str,
    endpoint: str,
    parameter: str = "",
    technique: str = "",
    severity: Severity = Severity.MEDIUM,
    remediation: str = "",
) -> FindingResult:
    """Factory for a blank FindingResult ready to be populated."""
    return FindingResult(
        vuln_name=vuln_name,
        endpoint=endpoint,
        parameter=parameter,
        technique=technique,
        severity=severity,
        remediation=remediation,
    )


def confidence_from_hits(confirmed_hits: int, total_probes: int) -> float:
    """Simple ratio-based confidence, never exceeds 0.95 on probes alone."""
    if total_probes == 0:
        return 0.0
    ratio = confirmed_hits / total_probes
    return min(0.95, ratio * 0.95)
