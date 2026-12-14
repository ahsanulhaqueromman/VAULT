from django.urls import path

from presentation.racks import views

urlpatterns = [
    path("api/racks", views.racks, name="api-racks"),
    path("api/racks/<int:pk>", views.rack_detail, name="api-rack-detail"),
    path("api/racks/<int:pk>/elevation.pdf", views.rack_pdf, name="api-rack-pdf"),
    path("api/racks/<int:rack_id>/items", views.rack_items, name="api-rack-items"),
    path("api/racks/items/<int:pk>", views.rack_item_detail, name="api-rack-item-detail"),
]
