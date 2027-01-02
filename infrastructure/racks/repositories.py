"""Racks ORM repository adapter: converts Django rows to domain entities and back."""
from contextlib import contextmanager

from django.db import IntegrityError, transaction

from domain.racks.entities import Rack, RackItem
from domain.shared.errors import Conflict, ValidationError
from infrastructure.racks.models import Rack as RackRow
from infrastructure.racks.models import RackItem as RackItemRow

RACK_FIELDS = ("name", "site", "room", "u_height", "depth_mm", "power_budget_w", "notes")
ITEM_FIELDS = ("rack_id", "device_id", "label", "category", "vendor", "model_name", "mgmt_ip", "serial_number",
               "start_u", "u_size", "face", "power_w", "port_count", "notes")


def _to_rack(row):
    return Rack(id=row.pk, created_at=row.created_at, **{f: getattr(row, f) for f in RACK_FIELDS})


def _to_item(row):
    return RackItem(id=row.pk, **{f: getattr(row, f) for f in ITEM_FIELDS})


class DjangoRackRepository:
    @contextmanager
    def lock_racks(self, rack_ids):
        ids = sorted({int(i) for i in rack_ids if i is not None})
        with transaction.atomic():
            if ids:
                list(RackRow.objects.select_for_update().filter(pk__in=ids).order_by("pk"))
            yield

    def list_racks(self):
        return [_to_rack(row) for row in RackRow.objects.order_by("site", "name", "id")]

    def layout(self):
        # Occupancy and power summaries do not need serial numbers, free text
        # or telemetry for every unit in the data centre.
        fields = ("id", "rack_id", "device_id", "category", "start_u", "u_size", "face", "power_w")
        return [RackItem(label="", **r) for r in RackItemRow.objects.order_by(
            "rack_id", "-start_u", "face", "pk").values(*fields)]

    def rack_page(self, paging, keys, *, sites=False):
        # Each key is a site or rack, sorted by its derived capacity metric.
        from django.db import connection

        window, meta = paging.window(len(keys))
        source = ("SELECT DISTINCT site AS key FROM racks_rack" if sites
                  else "SELECT id AS key FROM racks_rack")
        kind = "text" if sites else "bigint"
        with connection.cursor() as cursor:
            cursor.execute(f"""
                SELECT key FROM unnest(%s::{kind}[]) WITH ORDINALITY AS eligible(key, pos)
                JOIN ({source}) inventory USING (key) ORDER BY pos LIMIT %s OFFSET %s
            """, [keys, paging.size, window.start])
            return [key for key, in cursor.fetchall()], meta

    def _equipment(self, filters, categories):
        from django.db.models import CharField, F, Q, Value
        from django.db.models.functions import Concat

        rows = RackItemRow.objects.all()
        for key, field in (("site", "rack__site"), ("rack", "rack_id"), ("face", "face")):
            value = filters.get(key, "all")
            if value != "all":
                if key == "rack" and (not value.isdecimal() or len(value) > 18):
                    raise ValidationError("Invalid rack")
                rows = rows.filter(**{field: value})
        if filters.get("layer", "all") != "all":
            rows = rows.filter(category__in=[k for k, cat in categories.items() if cat["group"] == filters["layer"]])
        if filters.get("link") in ("linked", "standalone"):
            rows = rows.filter(device__isnull=filters["link"] == "standalone")
        term = filters.get("q", "").strip()
        if term:
            end = F("start_u") + F("u_size") - 1
            rows = rows.alias(slot=Concat(Value("u"), "start_u", Value("-"), end, Value(" u"), end,
                                          output_field=CharField()))
            match = Q(category__in=[k for k, cat in categories.items() if term.lower() in cat["label"].lower()])
            for field in ("label", "vendor", "model_name", "mgmt_ip", "serial_number", "notes", "slot",
                          "device__name", "device__ip", "device__device_type", "rack__name", "rack__site",
                          "rack__room", "rack__notes"):
                match |= Q(**{field + "__icontains": term})
            rows = rows.filter(match)
        return rows

    def matching_rack_ids(self, term, categories):
        return set(self._equipment({"q": term}, categories).order_by().values_list("rack_id", flat=True).distinct())

    def equipment_page(self, paging, filters, categories):
        rows = self._equipment(filters, categories)
        window, meta = paging.window(rows.count())
        rows = rows.order_by("rack__site", "rack__name", "rack_id", "-start_u", "face", "pk")[window]
        return [_to_item(row) for row in rows], meta

    def get_rack(self, rack_id):
        row = RackRow.objects.filter(pk=rack_id).first()
        return _to_rack(row) if row else None

    def rack_name_in_use(self, site, name, exclude_id=None):
        rows = RackRow.objects.filter(site__iexact=site, name__iexact=name)
        if exclude_id is not None:
            rows = rows.exclude(pk=exclude_id)
        return rows.exists()

    def save_rack(self, rack):
        values = {f: getattr(rack, f) for f in RACK_FIELDS}
        try:
            if rack.id is None:
                row = RackRow.objects.create(**values)
                rack.id, rack.created_at = row.pk, row.created_at
            else:
                RackRow.objects.filter(pk=rack.id).update(**values)
        except IntegrityError:
            raise Conflict(f"Rack '{rack.name}' already exists in {rack.site}", field="name")
        return rack

    def delete_rack(self, rack_id):
        deleted, _ = RackRow.objects.filter(pk=rack_id).delete()
        return bool(deleted)

    def list_items(self, rack_id=None):
        rows = RackItemRow.objects.order_by("-start_u", "face", "id")
        if rack_id is not None:
            rows = rows.filter(rack_id=rack_id)
        return [_to_item(row) for row in rows]

    def get_item(self, item_id):
        row = RackItemRow.objects.filter(pk=item_id).first()
        return _to_item(row) if row else None

    def save_item(self, item):
        values = {f: getattr(item, f) for f in ITEM_FIELDS}
        try:
            if item.id is None:
                row = RackItemRow.objects.create(**values)
                item.id = row.pk
            else:
                RackItemRow.objects.filter(pk=item.id).update(**values)
        except IntegrityError:
            raise ValidationError("Selected device or rack no longer exists")
        return item

    def delete_item(self, item_id):
        deleted, _ = RackItemRow.objects.filter(pk=item_id).delete()
        return bool(deleted)
