# Configuration backup compression

VAULT leaves compression off by default. Set `DBMS_BACKUP_COMPRESSION=1` in
the environment of the processes that write backups and restart those processes.
The setting affects future writes only. No migration or bulk rewrite is needed.

For configurations from 1 KiB through 64 MiB, VAULT tries gzip level 6 before
encryption. If compression saves more than 32 bytes, it writes an encrypted
v2 snapshot. Other configurations use encrypted v1. The filename and recovery
point stay the same. The checksum covers the stored file.

## Verification and rollback

1. Save a new backup and verify its checksum in Configuration Backups.
2. Check that the configuration opens and that a known route appears after
   indexing. Small files may still be v1 even with compression enabled.
3. To stop compressing new backups, set `DBMS_BACKUP_COMPRESSION=0` and
   restart the writers. This release can still read existing v2 backups.

Keep the recovery keys and their rotation archives with the backup set.
Before downgrading to a release without a v2 reader, verify recovery using
a compatible release and retain the original files and keys. Turning off
compression does not convert existing v2 files.
