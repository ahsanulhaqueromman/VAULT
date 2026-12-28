"""Scheduling - the SettingsStore port (domain/scheduling/ports.py) on the AppSetting table."""
from infrastructure.scheduling import selectors, services
from infrastructure.scheduling.models import AppSetting


class DjangoSettingsStore:
    def get(self, key):
        return selectors.get_setting(key)

    def many(self, keys):
        return dict(AppSetting.objects.filter(key__in=list(keys)).values_list("key", "value"))

    def put(self, values):
        services.put_settings(values)
