from django.urls import path

from presentation.operations import views

urlpatterns = [
    path("api/operations/runs", views.runs, name="api-ops-runs"),
    path("api/operations/runs/<str:job_id>", views.run_detail, name="api-ops-run"),
    path("api/operations/health", views.device_health, name="api-ops-health"),
]
