from django.apps import AppConfig


class AuditConfig(AppConfig):
    name = "infrastructure.audit"
    label = "audit"
    verbose_name = "Audit trail (who did what, sign-ins)"
    default_auto_field = "django.db.models.BigAutoField"
