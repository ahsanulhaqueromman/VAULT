from django.urls import path

from presentation.compliance import views

urlpatterns = [
    path("api/compliance", views.overview, name="api-compliance"),
    path("api/compliance/check", views.check_all, name="api-compliance-check"),
    path("api/compliance/check/<int:device_id>", views.check_device, name="api-compliance-check-device"),
    path("api/compliance/rules", views.rules, name="api-compliance-rules"),
    path("api/compliance/rules/<int:rule_id>", views.rule_detail, name="api-compliance-rule"),
    path("api/compliance/baseline/<int:device_id>", views.baseline, name="api-compliance-baseline"),
]
