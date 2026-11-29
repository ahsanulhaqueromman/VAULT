"""Configuration compliance: rules a saved configuration must (or must not) match, and golden baselines."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional

PRESENT, ABSENT = "present", "absent"           # the configuration must contain / must not contain the pattern
KINDS = (PRESENT, ABSENT)
SEVERITIES = ("critical", "warning", "info")
SEVERITY_RANK = {"critical": 0, "warning": 1, "info": 2}


@dataclass
class Rule:
    """A regular expression checked line by line (multiline mode) against a device's newest configuration.
    device_types empty = every device; otherwise only devices of those types (domain.devices.vendors keys)."""
    id: Optional[int]
    name: str
    pattern: str
    kind: str = PRESENT
    severity: str = "warning"
    device_types: tuple = ()
    description: str = ""
    enabled: bool = True

    def applies_to(self, device_type):
        return self.enabled and (not self.device_types or device_type in self.device_types)


@dataclass(frozen=True)
class Finding:
    """The outcome of one rule on one configuration. evidence: the first offending line (ABSENT rules)."""
    rule_id: Optional[int]
    rule: str
    severity: str
    kind: str
    passed: bool
    evidence: str = ""


@dataclass
class DeviceCompliance:
    device_id: int
    checked_at: datetime
    filename: str
    findings: list = field(default_factory=list)
    baseline: str = ""              # approved version the configuration was compared with ("" = none)
    drift_added: int = 0
    drift_removed: int = 0

    @property
    def drifted(self):
        return bool(self.baseline) and bool(self.drift_added or self.drift_removed)

    @property
    def failed(self):
        return [f for f in self.findings if not f.passed]

    @property
    def status(self):
        """'ok', or the worst severity among the failed rules."""
        failed = self.failed
        if not failed:
            return "ok"
        return min((f.severity for f in failed), key=lambda s: SEVERITY_RANK.get(s, 9))


@dataclass
class Baseline:
    """The approved ('golden') configuration version of one device."""
    device_id: int
    filename: str
    approved_by: str
    approved_at: datetime
    note: str = ""


@dataclass(frozen=True)
class Drift:
    """Lines added to / removed from the configuration since its baseline (volatile lines ignored)."""
    baseline: str
    current: str
    added: tuple
    removed: tuple

    @property
    def drifted(self):
        return bool(self.added or self.removed)
