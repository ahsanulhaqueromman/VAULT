from django.apps import AppConfig


class ComplianceConfig(AppConfig):
    name = "infrastructure.compliance"
    label = "compliance"
    verbose_name = "Configuration compliance"
    default_auto_field = "django.db.models.BigAutoField"
