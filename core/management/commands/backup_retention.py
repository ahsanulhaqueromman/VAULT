"""Prune old snapshots safely. Dry-run by default; pass --apply to delete files."""
from datetime import timedelta
from pathlib import Path
import shutil

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from infrastructure.backups.repositories import _order_key, protected, retention_fallback
from infrastructure.backups.services import backup_files_changed


class Command(BaseCommand):
    help = 'List or remove backup snapshots older than N days, preserving each device latest snapshot.'

    def add_arguments(self, parser):
        parser.add_argument('--days', type=int, default=180, help='Retention age in days (default: 180)')
        parser.add_argument('--apply', action='store_true', help='Actually delete eligible files; without this, dry-run only')

    def handle(self, *args, **options):
        days = options['days']
        if days < 1:
            raise CommandError('--days must be at least 1')
        root = Path(settings.BACKUP_DIR).resolve()
        if not root.is_dir():
            self.stdout.write('Backup directory does not exist; nothing to do.')
            return
        cutoff = timezone.now().timestamp() - timedelta(days=days).total_seconds()
        count = freed = 0
        for device_dir in (p for p in root.iterdir() if p.is_dir() and not p.is_symlink()):
            try:
                snapshots = sorted(
                    (p for p in device_dir.rglob('*.txt') if p.is_file() and not p.is_symlink()),
                    key=_order_key,
                )
            except OSError as exc:
                self.stderr.write(f'Could not scan {device_dir}: {exc}')
                continue
            fallback = retention_fallback(device_dir, snapshots, cutoff)
            removed_here = False
            for path in snapshots[:-1]:  # always preserve the latest snapshot for each device
                try:
                    resolved = path.resolve()
                    if (root not in resolved.parents or _order_key(path)[0] >= cutoff
                            or path == fallback or protected(path)):
                        continue
                    size = path.stat().st_size
                    count += 1
                    freed += size
                    self.stdout.write(f"{'DELETE' if options['apply'] else 'WOULD DELETE'} {path.relative_to(root)}")
                    if options['apply']:
                        path.unlink()
                        removed_here = True
                        for sidecar in (path.with_suffix(path.suffix + '.sha256'), path.with_suffix('.sha256')):
                            if sidecar.is_file() and not sidecar.is_symlink() and root in sidecar.resolve().parents:
                                sidecar.unlink()
                        for parent in path.parents:
                            if parent == device_dir or parent == root:
                                break
                            if any(parent.rglob('*.txt')) or any(parent.rglob('*.part')):
                                break
                            shutil.rmtree(parent)
                except OSError as exc:
                    self.stderr.write(f'Could not process {path}: {exc}')
            if removed_here:
                backup_files_changed(device_dir)    # the web process re-reads this device's version list
        mode = 'Deleted' if options['apply'] else 'Dry run: eligible'
        self.stdout.write(self.style.WARNING(f'{mode}: {count} snapshots, approximately {freed / (1024**2):.2f} MiB.'))
        if not options['apply']:
            self.stdout.write('No files were deleted. Re-run with --apply only after reviewing the list.')
