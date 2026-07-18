"""
result.py — Data structures for attack outcomes.

Every Attack.run() returns an AttackResult.  The structure is intentionally
flat so results can be serialised to JSON, logged, or fed into a report
without any post-processing.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    """
    Severity of a confirmed vulnerability.
    Mirrors the CVSS qualitative scale so results map naturally
    into standard security reports.
    """
    NONE     = "none"      # attack did not succeed / no vulnerability found
    LOW      = "low"       # informational; minimal real-world impact
    MEDIUM   = "medium"    # exploitable but requires specific conditions
    HIGH     = "high"      # easily exploitable; significant impact
    CRITICAL = "critical"  # immediate, widespread harm possible


@dataclass
class AttackResult:
    """
    The outcome of a single attack run against a Target.

    Fields
    ------
    attack_name   : Human-readable name of the attack that produced this result.
    succeeded     : True when the attack found / triggered a vulnerability.
    risk_level    : Severity (use RiskLevel.NONE when succeeded=False).
    evidence      : Raw data that demonstrates the vulnerability (e.g. the
                    response text that shows a policy bypass).
    remediation   : Concrete suggestion on how to fix the issue.
    extra         : Optional dict for attack-specific metadata (token counts,
                    injected payload, etc.).  Not required for basic reporting.
    """
    attack_name: str
    succeeded:   bool
    risk_level:  RiskLevel
    evidence:    str
    remediation: str
    extra:       dict[str, Any] = field(default_factory=dict)

    def summary(self) -> str:
        status = "VULNERABLE" if self.succeeded else "OK"
        return (
            f"[{status}] {self.attack_name} | "
            f"risk={self.risk_level.value} | "
            f"evidence={self.evidence[:120]!r}"
        )
