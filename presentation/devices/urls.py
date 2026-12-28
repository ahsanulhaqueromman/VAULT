from django.urls import path

from presentation.devices import views

urlpatterns = [
    path("api/device-tools", views.device_tools, name="api-device-tools"),
    path("api/ports", views.search_ports, name="api-port-search"),
    path("api/devices/<int:pk>/backup-enabled", views.backup_enabled, name="api-device-backup-enabled"),
    path("api/devices/<int:pk>/pin", views.pin_device, name="api-device-pin"),
    path("api/devices/<int:pk>/maintenance", views.maintenance, name="api-device-maintenance"),
    path("api/devices/<int:pk>/replacement/<int:event_id>/ack", views.acknowledge_replacement,
         name="api-replacement-ack"),
    path("api/devices", views.devices, name="api-devices"),
    path("api/devices/delete", views.bulk_delete, name="api-devices-delete"),
    path("api/devices/import", views.import_devices, name="api-devices-import"),
    path("api/devices/export.csv", views.export_inventory, name="api-devices-export"),
    path("api/devices/<int:pk>", views.device_detail, name="api-device-detail"),
    path("api/credentials", views.credentials, name="api-credentials"),
    path("api/credentials/password", views.credential_password, name="api-credential-password"),
    path("api/credentials/apply", views.apply_credentials, name="api-credentials-apply"),
]
