from django.db import models
from django.utils import timezone


class Rack(models.Model):
    """One physical equipment cabinet in a Data Center or PoP."""
    name = models.CharField(max_length=80)
    site = models.CharField(max_length=80, default="Main Data Center")
    room = models.CharField(max_length=80, blank=True, default="")
    u_height = models.PositiveSmallIntegerField(default=42)
    depth_mm = models.PositiveSmallIntegerField(default=1000)
    power_budget_w = models.PositiveIntegerField(default=0)
    notes = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(default=timezone.now)

    class Meta:
        ordering = ["site", "name", "id"]
        constraints = [
            models.UniqueConstraint(fields=["site", "name"], name="rack_unique_site_name"),
        ]

    def __str__(self):
        return f"{self.site} · {self.name} ({self.u_height}U)"


class RackItem(models.Model):
    """One switch, router, firewall, server, ODF, PDU, or UPS mounted inside a Rack."""
    rack = models.ForeignKey(Rack, on_delete=models.CASCADE, related_name="items")
    device = models.ForeignKey(
        "devices.Device", null=True, blank=True, on_delete=models.SET_NULL, related_name="rack_mounts"
    )
    label = models.CharField(max_length=120)
    category = models.CharField(max_length=24, default="switch")
    vendor = models.CharField(max_length=60, blank=True, default="")
    model_name = models.CharField(max_length=120, blank=True, default="")
    mgmt_ip = models.CharField(max_length=64, blank=True, default="")
    serial_number = models.CharField(max_length=80, blank=True, default="")
    start_u = models.PositiveSmallIntegerField(default=1)
    u_size = models.PositiveSmallIntegerField(default=1)
    face = models.CharField(max_length=8, default="front")
    power_w = models.PositiveIntegerField(default=0)
    port_count = models.PositiveSmallIntegerField(default=24)
    notes = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["-start_u", "face", "id"]
        indexes = [models.Index(fields=["rack", "start_u"], name="rackitem_rack_u")]

    def __str__(self):
        return f"{self.label} ({self.rack.name} U{self.start_u})"
