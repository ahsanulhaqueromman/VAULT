"""Check exact files outside web requests. Log success alone cannot prove recovery."""
import logging
import zlib
from contextlib import contextmanager
from datetime import timedelta

from django.db import connection, transaction
from django.db.models import F, Q
from django.utils import timezone

from core.exceptions import ApiError
from infrastructure.backups import repositories as storage
from infrastructure.backups.models import RecoveryPoint
from infrastructure.shared.db_locks import advisory_xact_lock

logger = logging.getLogger("dbms")


def other_owner(folder, device_id):
    """A current reference also protects the folder if log retention removed its history."""
    return (RecoveryPoint.objects.filter(folder__iexact=folder, device__ip=F("ip"))
            .exclude(device_id=device_id).values_list("ip", flat=True).first())


def _folder_lock_key(folder):
    return 0x5641464200000000 | zlib.crc32(folder.lower().encode())


def folder_lock(folder):
    return advisory_xact_lock(_folder_lock_key(folder))


@contextmanager
def try_folder_read(folder):
    """Yield false while a backup owns the PostgreSQL publication lock."""
    with transaction.atomic():
        with connection.cursor() as cur:
            cur.execute("SELECT pg_try_advisory_xact_lock_shared(%s)",[_folder_lock_key(folder)])
            acquired=cur.fetchone()[0]
        yield acquired


def publication_in_progress():
    """Conservative gap recovery guard: never accept a plan across an in-flight publisher."""
    with connection.cursor() as cur:
        cur.execute("""SELECT EXISTS(SELECT 1 FROM pg_locks
            WHERE locktype='advisory' AND classid::bigint=%s AND objsubid=1
            AND mode='ExclusiveLock' AND granted)""",[_folder_lock_key("")>>32])
        return bool(cur.fetchone()[0])


def bind(device, folder, path, collected_at):
    """Serialize the final ownership check through commit, including across worker processes."""
    with folder_lock(folder):
        if other_owner(folder, device.id):
            raise ValueError("Another device owns this backup folder")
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
