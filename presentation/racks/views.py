"""Racks HTTP views: /api/racks, /api/racks/<id>, /api/racks/<id>/elevation.pdf, /api/racks/items/<id>."""
from django.http import HttpResponse, JsonResponse

from config import container
from domain.shared.errors import PermissionDenied, ValidationError
from domain.shared.pagination import PageRequest
from core.api import actor_of, api
from core.utils import fmt_dt, parse_json
from presentation.shared.audit import record_audit


def _format_rack(rack):
    rack["created_at"] = fmt_dt(rack.get("created_at"))
    for item in rack["items"]:
        dev = item.get("device")
        if dev and dev.get("last_run"):
            dev["last_run"] = fmt_dt(dev["last_run"])
    return rack


@api(GET="viewer", POST="operator")
def racks(request):
    """GET: all racks, mounted hardware, per-site summaries, capacity metrics and inventory devices.
    POST: create a new rack."""
    if request.method == "GET":
        paging = PageRequest.optional(request.GET)
        view = request.GET.get("view")
        if view == "directory" and not request.user.has_role("operator"):
            raise PermissionDenied("Mount directory requires operator access")
        if view in {"directory", "elevation"} and not paging:
            raise ValidationError("Page and size required")
        if paging:
            data = container.racks().page(paging, request.GET)
        else:
            data = container.racks().overview(export=view == "export")
        for rack in data["racks"]:
            _format_rack(rack)
        return JsonResponse(data)
    data = parse_json(request)
    rack = container.racks().create_rack(data)
    record_audit(request, "rack.add", f"{rack.site} / {rack.name}", f"{rack.u_height}U")
    return JsonResponse({"ok": True, "id": rack.id})


@api(GET="viewer", PUT="operator", DELETE="admin")
def rack_detail(request, pk):
    """Read, edit or delete a cabinet. Removing mounts keeps inventory devices."""
    if request.method == "GET":
        detail = container.racks().rack_detail_payload(pk)
        return JsonResponse(_format_rack(detail))
    if request.method == "DELETE":
        rack = container.racks().delete_rack(pk)
        record_audit(request, "rack.delete", f"{rack.site} / {rack.name}", "Rack removed")
        return JsonResponse({"ok": True})
    data = parse_json(request)
    rack = container.racks().update_rack(pk, data)
    record_audit(request, "rack.update", f"{rack.site} / {rack.name}", f"{rack.u_height}U")
    return JsonResponse({"ok": True, "id": rack.id})


@api(POST="operator")
def rack_items(request, rack_id):
    """POST: mount a switch, router, firewall, server, ODF, patch panel, PDU or UPS in this rack."""
    data = parse_json(request)
    item, rack = container.racks().mount_item(rack_id, data)
    end_u = item.start_u + item.u_size - 1
    span = f"U{item.start_u}" if item.u_size == 1 else f"U{item.start_u}-U{end_u}"
    record_audit(request, "rack.mount", f"{rack.name} {span}", f"{item.label} ({item.category}, {item.face})")
    return JsonResponse({"ok": True, "id": item.id})


@api(PUT="operator", DELETE="operator")
def rack_item_detail(request, pk):
    """PUT: move or update a mounted unit. DELETE: unmount from rack (Device Inventory record stays)."""
    if request.method == "DELETE":
        item, rack = container.racks().unmount_item(pk)
        rname = rack.name if rack else f"Rack #{item.rack_id}"
        record_audit(request, "rack.unmount", f"{rname} U{item.start_u}", item.label)
        return JsonResponse({"ok": True})
    data = parse_json(request)
    item, rack = container.racks().update_item(pk, data)
    end_u = item.start_u + item.u_size - 1
    span = f"U{item.start_u}" if item.u_size == 1 else f"U{item.start_u}-U{end_u}"
    record_audit(request, "rack.move_or_edit", f"{rack.name} {span}", f"{item.label} ({item.face})")
    return JsonResponse({"ok": True, "id": item.id})


@api(GET="viewer")
def rack_pdf(request, pk):
    """GET: download a vector A4 Engineering Rack Elevation & Equipment Schedule PDF for one rack."""
    face = request.GET.get("face", "auto")
    top_down = request.GET.get("order", "down") != "up"
    pdf_bytes, filename = container.racks().rack_pdf(
        pk,
        face=face,
        top_down=top_down,
        generated_by=actor_of(request).username,
    )
    record_audit(request, "rack.export_pdf", filename, f"face={face}")
    response = HttpResponse(pdf_bytes, content_type="application/pdf")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    response["Cache-Control"] = "no-store"
    return response
