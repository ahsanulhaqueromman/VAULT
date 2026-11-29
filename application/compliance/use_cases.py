"""Compliance use cases: rules, checks after every backup, golden baselines and drift."""
from domain.backups.secret_masking import mask_line
from domain.compliance import rules as policy
from domain.compliance.entities import SEVERITY_RANK, Baseline, DeviceCompliance
from domain.shared.errors import NotFound, ValidationError


class ComplianceUseCases:
    def __init__(self, rules, results, baselines, configs, clock, runner=None):
        self.rules, self.results, self.baselines, self.configs, self.clock = rules, results, baselines, configs, clock
        self.runner = runner

    # ---------- rules (administrators) ----------
    def list_rules(self):
        return self.rules.all()

    def add_rule(self, payload):
        rule = policy.validate_rule(payload)
        if rule.name in self.rules.names():
            raise ValidationError("A rule with that name already exists")
        return self.rules.save(rule)

    def update_rule(self, rule_id, payload):
        old = self._rule(rule_id)
        rule = policy.validate_rule(payload, rule_id=old.id)
        if rule.name != old.name and rule.name in self.rules.names():
            raise ValidationError("A rule with that name already exists")
        return self.rules.save(rule)

    def delete_rule(self, rule_id):
        rule = self._rule(rule_id)
        self.rules.delete(rule.id)
        return rule

    def add_recommended(self):
        """Create the recommended rules that do not exist yet. Returns how many were added."""
        existing, added = self.rules.names(), 0
        for rule in policy.recommended_rules():
            if rule.name not in existing:
                self.rules.save(rule)
                added += 1
        return added

    # ---------- checks ----------
    def check_device(self, device_id, rules=None):
        """Evaluate the newest saved configuration (and its drift from the baseline). None: nothing saved yet."""
        device = self.configs.device(device_id)
        latest = self.configs.latest(device_id) if device else None
        if not latest:
            return None
        filename, text = latest
        rules = self.rules.all() if rules is None else rules
        result = DeviceCompliance(device_id, self.clock.now(), filename, policy.evaluate(rules, device[3], text))
        baseline = self.baselines.get(device_id)
        if baseline:
            try:
                d = self._drift(device_id, baseline, filename, text)
                result.baseline, result.drift_added, result.drift_removed = baseline.filename, len(d.added), len(d.removed)
            except NotFound:                       # the approved version was deleted: the baseline is gone too
                self.baselines.delete(device_id)
        self.results.save(result)
        return result

    def check_all(self):
        rules, count = self.rules.all(), 0
        for device_id, *_ in self.configs.devices():
            if self.check_device(device_id, rules):
                count += 1
        return count

    def start_check_all(self):
        """Check every device in the background. False: a full check is already running."""
        return self.runner.start("compliance-check", self.check_all)

    def checking(self):
        return bool(self.runner) and self.runner.running("compliance-check")

    def overview(self, actor):
        """{"rules": n, "devices": [...], "totals": {...}} for the Compliance page."""
        known = {d[0]: d for d in self.configs.devices()}
        rows, totals = [], {"ok": 0, "critical": 0, "warning": 0, "info": 0, "drifted": 0, "unchecked": 0}
        results = {r.device_id: r for r in self.results.all()}
        for device_id, name, ip, device_type in known.values():
            r = results.get(device_id)
            if r is None:
                totals["unchecked"] += 1
                rows.append({"id": device_id, "name": name, "ip": ip, "type": device_type, "status": "unchecked",
                             "failed": [], "passed": 0, "baseline": "", "drift": None, "checked_at": None,
                             "file": ""})
                continue
            totals[r.status] += 1
            totals["drifted"] += r.drifted
            failed = sorted(r.failed, key=lambda f: SEVERITY_RANK.get(f.severity, 9))
            rows.append({"id": device_id, "name": name, "ip": ip, "type": device_type, "status": r.status,
                         "failed": [self._finding(f, actor) for f in failed],
                         "passed": len(r.findings) - len(failed), "baseline": r.baseline,
                         "drift": {"added": r.drift_added, "removed": r.drift_removed} if r.baseline else None,
                         "checked_at": r.checked_at, "file": r.filename})
        rank = {"critical": 0, "warning": 1, "info": 2, "ok": 3, "unchecked": 4}
        rows.sort(key=lambda row: (rank[row["status"]], not row["drift"] or not any(row["drift"].values()),
                                   row["name"].lower()))
        return {"rules": sum(1 for r in self.rules.all() if r.enabled), "devices": rows, "totals": totals,
                "checking": self.checking()}

    def problems(self):
        """Counts for the notification centre: (devices failing a critical rule, devices drifted)."""
        results = self.results.all()
        return (sum(1 for r in results if r.status == "critical"), sum(1 for r in results if r.drifted))

    # ---------- baselines ----------
    def approve_baseline(self, device_id, filename, actor, note=""):
        """Mark a saved version (default: the newest) as this device's approved configuration."""
        if not self.configs.device(device_id):
            raise NotFound("Device not found")
        if not filename:
            latest = self.configs.latest(device_id)
            if not latest:
                raise ValidationError("This device has no saved configuration yet")
            filename = latest[0]
        self.configs.version(device_id, filename)            # NotFound when it does not exist
        baseline = Baseline(device_id, filename, actor.username, self.clock.now(), str(note or "")[:200])
        self.baselines.save(baseline)
        self.check_device(device_id)
        return baseline

    def clear_baseline(self, device_id):
        self.baselines.delete(device_id)
        self.check_device(device_id)

    def drift(self, device_id, actor):
        """The drift lines of one device (secrets hidden for non-administrators)."""
        baseline = self.baselines.get(device_id)
        if not baseline:
            raise NotFound("No approved baseline for this device")
        latest = self.configs.latest(device_id)
        if not latest:
            raise NotFound("This device has no saved configuration")
        d = self._drift(device_id, baseline, *latest)
        hide = (lambda line: line) if actor.is_admin else mask_line
        return {"baseline": d.baseline, "current": d.current, "approved_by": baseline.approved_by,
                "approved_at": baseline.approved_at, "note": baseline.note, "drifted": d.drifted,
                "added": [hide(x) for x in d.added], "removed": [hide(x) for x in d.removed]}

    # ---------- helpers ----------
    def _drift(self, device_id, baseline, filename, text):
        old = self.configs.version(device_id, baseline.filename)
        return policy.drift(baseline.filename, self.configs.normalize(old), filename, self.configs.normalize(text))

    def _rule(self, rule_id):
        rule = self.rules.get(rule_id)
        if not rule:
            raise NotFound("Rule not found")
        return rule

    @staticmethod
    def _finding(f, actor):
        evidence = f.evidence if actor.is_admin else mask_line(f.evidence)
        return {"rule": f.rule, "severity": f.severity, "kind": f.kind, "evidence": evidence}
