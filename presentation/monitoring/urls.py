from django.urls import path

from presentation.monitoring import views

urlpatterns = [
    path("api/ping", views.ping_all, name="api-ping"),
    path("api/power", views.power_status, name="api-power"),
    path("api/power/check", views.power_check, name="api-power-check"),
    path("api/power/settings", views.power_settings, name="api-power-settings"),
    path("api/dashboard", views.dashboard, name="api-dashboard"),
    path("api/dashboard/ssh", views.dashboard_ssh, name="api-dashboard-ssh"),
]
