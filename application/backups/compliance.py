"""Compliance - use cases: the rules (administrators add, change, turn off and delete them) and the check of the
newest saved configuration of every device against them.

The rules are domain/backups/compliance.py; the rules are stored through ComplianceRuleStore and the
configurations are read through BackupQueries.latest_configs (domain/backups/ports.py). The check always reads
the real configuration (a rule about an SNMP community must see it); for everyone but administrators the
evidence lines it shows are masked (domain/backups/secret_masking.py). Presentation gets an instance from
config/container.py.
"""
import time

from domain.backups import compliance, secret_masking
from domain.shared.errors import NotFound


class ComplianceUseCases:
    def __init__(self, store, queries, clock):
        """store: ComplianceRuleStore; queries: BackupQueries (latest_configs); clock() -> aware datetime."""
        self.store, self.queries, self.clock = store, queries, clock

    # ---------- rules ----------
    def rules(self):
        return self.store.all()

    def add(self, payload, username):
        return self.store.create(compliance.clean_rule(payload), username)

    def update(self, rule_id, payload, username):
        if not self.store.get(rule_id):
            raise NotFound("That rule no longer exists")
        return self.store.update(rule_id, compliance.clean_rule(payload), username)

    def delete(self, rule_id):
        rule = self.store.get(rule_id)
        if not rule:
            raise NotFound("That rule no longer exists")
        self.store.delete(rule_id)
        return rule

    def examples(self):
        """The example rules not added yet (compliance.EXAMPLES), with their index for add_example()."""
        have = self.store.all()
        return [{**e, "index": i} for i, e in enumerate(compliance.EXAMPLES)
                if not any(compliance.same_rule(e, r) for r in have)]

    def add_example(self, index, username):
        try:
            example = compliance.EXAMPLES[int(index)]
        except (TypeError, ValueError, IndexError):
            raise NotFound("That example does not exist")
        if any(compliance.same_rule(example, r) for r in self.store.all()):
            return None
        return self.store.create(compliance.clean_rule(example), username)

    # ---------- the check ----------
    def check(self, masked, seconds=30):
        """Every enabled rule on the newest saved configuration of every device.
        {checked_at, devices, compliant, failing_devices, passed, failed, score, partial,
         rules: [rule + applies, passed, failed, failing: [{device, file, time, lines: [{n, text}]}]],
         worst: [{device, file, failed, rules: [names]}]}. Stops after `seconds` (partial=True)."""
        rules = self.store.all()
        active = [(r, c) for r in rules if r["enabled"] for c in [compliance.compile_rule(r)] if c]
        out = {r["id"]: {**r, "applies": 0, "passed": 0, "failed": 0, "failing": []} for r in rules}
        worst, devices, compliant, partial = [], 0, 0, False
        if active:
            end = time.monotonic() + seconds
            for device, info, text in self.queries.latest_configs(False):
                if time.monotonic() > end:
                    partial = True
                    break
                devices += 1
                lines, broke = text.splitlines(), []
                for rule, compiled in active:
                    result = compliance.check(compiled, lines)
                    if result is None:
                        continue
                    row = out[rule["id"]]
                    row["applies"] += 1
                    ok, evidence = result
                    if ok:
                        row["passed"] += 1
                        continue
                    row["failed"] += 1
                    broke.append(rule["name"])
                    if len(row["failing"]) < compliance.MAX_FAILING:
                        row["failing"].append({"device": device, "file": info["file"], "time": info["time"],
                                               "lines": [{"n": n, "text": secret_masking.mask(t) if masked else t}
                                                         for n, t in evidence]})
                if broke:
                    worst.append({"device": device, "file": info["file"], "failed": len(broke), "rules": broke})
                else:
                    compliant += 1
        passed = sum(r["passed"] for r in out.values())
        failed = sum(r["failed"] for r in out.values())
        worst.sort(key=lambda w: (-w["failed"], w["device"].lower()))
        return {"checked_at": self.clock(), "devices": devices, "compliant": compliant,
                "failing_devices": len(worst), "passed": passed, "failed": failed,
                "score": round(100 * passed / (passed + failed)) if passed + failed else None,
                "partial": partial, "rules": [out[r["id"]] for r in rules], "worst": worst[:50]}
