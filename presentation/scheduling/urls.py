from django.urls import path

from presentation.scheduling import views

urlpatterns = [
    path("api/settings", views.settings_view, name="api-settings"),
    path("api/settings/logo", views.update_logo, name="api-settings-logo"),
    path("branding/logo", views.site_logo, name="site-logo"),
]
