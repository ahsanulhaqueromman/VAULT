from django.apps import AppConfig


class OperationsConfig(AppConfig):
    name = "infrastructure.operations"
    label = "operations"
    verbose_name = "Operations (show-command runs, device health)"
    default_auto_field = "django.db.models.BigAutoField"
