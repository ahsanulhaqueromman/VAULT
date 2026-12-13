from django.contrib import admin

from infrastructure.racks.models import Rack, RackItem


@admin.register(Rack)
class RackAdmin(admin.ModelAdmin):
    list_display = ("name", "site", "room", "u_height", "depth_mm", "power_budget_w")
    list_filter = ("site",)
    search_fields = ("name", "site", "room")


@admin.register(RackItem)
class RackItemAdmin(admin.ModelAdmin):
    list_display = ("label", "rack", "category", "start_u", "u_size", "face", "device")
    list_filter = ("category", "face", "rack")
    search_fields = ("label", "model_name", "serial_number")
