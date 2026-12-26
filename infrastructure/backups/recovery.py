"""Check exact files outside web requests. Log success alone cannot prove recovery."""
import logging
from datetime import timedelta

from django.db.models import F, Q
from django.utils import timezone

from core.exceptions import ApiError
from infrastructure.backups import repositories as storage
from infrastructure.backups.models import RecoveryPoint

logger = logging.getLogger("dbms")


def bind(device, folder, path, collected_at):
    """Run in the log transaction. New references start unverified."""
    point, _ = RecoveryPoint.objects.update_or_create(
        device_id=device.id, defaults={
            "ip": device.ip, "folder": folder,
            "file": path.relative_to(storage.device_folder(folder)).as_posix(),
            "collected_at": collected_at, "captured_at": storage._snapshot_datetime(path),
            "checked_at": None, "state": "unknown",
        })
    return point


def check(point):
    """A slow check cannot overwrite a new collection, deletion or newer check."""
    began = timezone.now()
    try:
        status, _ = storage.verify_snapshot(point.folder, point.file)
    except ApiError as exc:
        status = "missing" if exc.status == 404 else "unknown"
    except OSError:
        status = "unknown"
    saved = RecoveryPoint.objects.filter(
        device_id=point.device_id, collected_at=point.collected_at, folder=point.folder,
        file=point.file, checked_at=point.checked_at,
    ).update(state=status, checked_at=began)
    return status if saved else "unknown"


def recheck():
    """A bounded batch per tick. Slow sweeps visibly age out."""
    due = timezone.now() - timedelta(minutes=10)
    points = RecoveryPoint.objects.filter(Q(checked_at__isnull=True) | Q(checked_at__lt=due))
    for point in points.order_by(F("checked_at").asc(nulls_first=True), "device_id")[:500]:
        try:
            check(point)
        except Exception:
            logger.exception("Recovery verification failed for device %s", point.device_id)


def invalidate(**filters):
    """Invalidate before removal. A failed unlink is reconciled by the next check."""
    RecoveryPoint.objects.filter(**filters).update(state="missing", checked_at=timezone.now())
