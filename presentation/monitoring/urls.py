from django.urls import path

from presentation.monitoring import views

urlpatterns = [
    path("api/ping", views.ping_all, name="api-ping"),
    path("api/devices/<int:pk>/uptime", views.device_uptime, name="api-device-uptime"),
    path("api/dashboard", views.dashboard, name="api-dashboard"),
    path("api/dashboard/ssh", views.dashboard_ssh, name="api-dashboard-ssh"),
]
