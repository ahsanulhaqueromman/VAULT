"""Compliance rules in the database (domain/backups/ports.py ComplianceRuleStore)."""
from django.utils import timezone

from infrastructure.backups.models import ComplianceRule

FIELDS = ("id", "name", "kind", "text", "applies_if", "enabled", "updated_at", "updated_by")


class DjangoComplianceRules:
    def all(self):
        return list(ComplianceRule.objects.values(*FIELDS))

    def get(self, rule_id):
        return ComplianceRule.objects.filter(pk=rule_id).values(*FIELDS).first()

    def create(self, rule, username):
        obj = ComplianceRule.objects.create(**rule, updated_by=username, updated_at=timezone.now())
        return self.get(obj.pk)

    def update(self, rule_id, rule, username):
        ComplianceRule.objects.filter(pk=rule_id).update(**rule, updated_by=username, updated_at=timezone.now())
        return self.get(rule_id)

    def delete(self, rule_id):
        ComplianceRule.objects.filter(pk=rule_id).delete()
