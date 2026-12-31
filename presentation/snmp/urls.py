from django.urls import path

from presentation.snmp import views

urlpatterns = [
    path("api/snmp/ip-search", views.ip_search, name="api-snmp-ip-search"),
    path("api/snmp/duplicate-counts", views.duplicate_counts, name="api-snmp-duplicate-counts"),
    path("api/snmp/duplicate-ips", views.duplicate_ips, name="api-snmp-duplicate-ips"),
    path("api/snmp/ip-refresh", views.ip_refresh, name="api-snmp-ip-refresh"),
    path("api/snmp/ip-coverage", views.missing_ip_devices, name="api-snmp-ip-coverage"),
    path("api/snmp/unpolled", views.unpolled_devices, name="api-snmp-unpolled"),
    path("api/snmp/profiles", views.profiles, name="api-snmp-profiles"),
    path("api/snmp/profiles/<int:pk>", views.profile_detail, name="api-snmp-profile-detail"),
    path("api/snmp/devices/<int:device_id>", views.device_snmp, name="api-snmp-device"),
    path("api/snmp/devices/<int:device_id>/poll", views.device_poll, name="api-snmp-device-poll"),
    path("api/snmp/devices/<int:device_id>/live", views.device_live, name="api-snmp-device-live"),
    path("api/snmp/devices/<int:device_id>/sync-rack", views.sync_rack, name="api-snmp-device-sync-rack"),
    path("api/snmp/reboots/<int:device_id>/acknowledge", views.acknowledge_reboot, name="api-snmp-reboot-ack"),
    path("api/snmp/reboots/acknowledge-all", views.acknowledge_all_reboots, name="api-snmp-reboot-ack-all"),
]
