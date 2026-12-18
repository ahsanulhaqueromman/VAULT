#!/usr/bin/env bash
# Disaster-recovery backup: dumps the "dbms" and "radius" PostgreSQL databases and copies the encryption /
# session keys into one timestamped set of files, so the whole system can be rebuilt if this server, its
# disk or its database is ever lost.
#
# This only WRITES to a local directory (default /var/backups/vault-dr). That copy is on the same disk as
# everything else, so it does NOT protect against losing this server. Copy that directory to another
# machine or off-site storage on your own (rsync/rclone/scp, or your existing backup system) - this script
# only prepares what to copy, and prunes old copies so the local directory does not grow forever.
#
# What it saves:
#   - pg_dump of the "dbms" database (devices, jobs, logs, settings, users, audit trail)
#   - pg_dump of the "radius" database (RADIUS/AAA users, NAS clients), if RADIUS_DB_PASSWORD is set
#   - secret.key and session.key - WITHOUT secret.key every saved device password becomes permanently
#     unreadable (it cannot be "reset"; devices would need their passwords re-entered one by one)
#   - the SSH known_hosts / per-device host-key files, so a restored server does not re-accept every
#     device's host key as if it were seeing it for the first time
# It does NOT copy the saved device configuration backups themselves (data/backups/, which can be large) -
# back those up with your normal file backup/snapshot, or add --with-configs to include them here too.
#
# Usage:  sudo bash /opt/vault/deploy/maintenance/backup_vault.sh [destination-dir] [--with-configs]
#         Reads DBMS_DB_* / RADIUS_DB_* / DBMS_DATA from /opt/vault/.env (ENV_FILE=... to use another file).
#         Keeps the newest DR_KEEP_DAYS (default 14) days of archives in the destination directory.
#
# Encryption (recommended): these files hold secret.key next to the database with the encrypted device
# passwords, so whoever gets a copy can read every device password. Set DBMS_DR_GPG_RECIPIENT (in .env or the
# environment) to a GPG key id / e-mail whose PUBLIC key is imported for root (sudo gpg --import key.asc):
# every file is then saved only as <name>.gpg. Keep the private key OFF this server; restore with
# gpg -d <file>.gpg > <file> on the machine that holds it.
#
# Run it daily from root's crontab for an automatic, unattended backup, for example:
#   0 3 * * * bash /opt/vault/deploy/maintenance/backup_vault.sh >> /var/log/dbms-dr-backup.log 2>&1
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/vault}"
ENV_FILE="${ENV_FILE:-$APP_DIR/.env}"
KEEP_DAYS="${DR_KEEP_DAYS:-14}"
STAMP="$(date +%Y%m%d-%H%M%S)"
WITH_CONFIGS=0
DEST=""
for a in "$@"; do
  case "$a" in
    --with-configs) WITH_CONFIGS=1 ;;
    *) DEST="$a" ;;
  esac
done
DEST="${DEST:-/var/backups/vault-dr}"

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '  \033[1;32mOK\033[0m    %s\n' "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0"
[ -r "$ENV_FILE" ] || die "Cannot read $ENV_FILE (set ENV_FILE=/path/to/.env)"
command -v pg_dump >/dev/null || die "pg_dump is not installed (apt install postgresql-client)"

env_get() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2- | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e 's/^["'\'']//' -e 's/["'\'']$//' || true; }
DATA_DIR="$(env_get DBMS_DATA)"; DATA_DIR="${DATA_DIR:-$APP_DIR/data}"
case "$DATA_DIR" in /*) ;; *) DATA_DIR="$APP_DIR/$DATA_DIR" ;; esac
DATA_DIR="$(realpath -m "$DATA_DIR")"
GPG_TO="${DBMS_DR_GPG_RECIPIENT:-$(env_get DBMS_DR_GPG_RECIPIENT)}"
if [ -n "$GPG_TO" ]; then
  command -v gpg >/dev/null || die "DBMS_DR_GPG_RECIPIENT is set but gpg is not installed (apt install gnupg)"
  gpg --batch --list-keys -- "$GPG_TO" >/dev/null 2>&1 \
    || die "No GPG public key for '$GPG_TO' in root's keyring (sudo gpg --import key.asc); nothing was saved"
fi
# protect FILE: chmod 600 and, with DBMS_DR_GPG_RECIPIENT, replace it by FILE.gpg (public-key encrypted).
# Prints the name that was kept.
protect() {
  chmod 600 "$1"
  if [ -n "$GPG_TO" ]; then
    # --trust-model always: the recipient is the key the administrator named and imported on purpose
    gpg --batch --yes --trust-model always --encrypt --recipient "$GPG_TO" --output "$1.gpg" -- "$1" \
      || { rm -f "$1" "$1.gpg"; die "GPG encryption of $(basename "$1") failed; the unencrypted file was removed"; }
    chmod 600 "$1.gpg"; rm -f "$1"
    echo "$1.gpg"
  else
    echo "$1"
  fi
}

mkdir -p "$DEST"; chmod 700 "$DEST"
# passwords go into a private temp file (PGPASSFILE), never on the command line
. "$(cd "$(dirname "$0")" && pwd)/../lib/pg.sh"

say "1. Database dumps"
pg_login DBMS "$ENV_FILE" || exit 1
DBMS_SQL="$DEST/dbms-$STAMP.sql.gz"
pg_dump_db "$DBMS_SQL" || die "pg_dump of $PG_DB failed"
DBMS_SQL="$(protect "$DBMS_SQL")"
ok "$PG_DB -> $(basename "$DBMS_SQL") ($(du -h "$DBMS_SQL" | cut -f1))"

RAD_PASS="$(env_get RADIUS_DB_PASSWORD)"
if [ -n "$RAD_PASS" ] && [ "$RAD_PASS" != "change-me" ]; then
  pg_login RADIUS "$ENV_FILE" || exit 1
  RAD_SQL="$DEST/radius-$STAMP.sql.gz"
  pg_dump_db "$RAD_SQL" || die "pg_dump of $PG_DB failed"
  RAD_SQL="$(protect "$RAD_SQL")"
  ok "$PG_DB -> $(basename "$RAD_SQL") ($(du -h "$RAD_SQL" | cut -f1))"
else
  echo "  RADIUS_DB_PASSWORD is not configured in $ENV_FILE; skipping the radius database dump."
fi

say "2. Encryption keys and SSH host keys"
[ -e "$DATA_DIR/secret.key" ] || die "secret.key was not found under $DATA_DIR - check DBMS_DATA / APP_DIR"
KEEP_LIST=()
for f in "$DATA_DIR/secret.key" "$DATA_DIR/secret.key.old" "$DATA_DIR/session.key" "$DATA_DIR/known_hosts"; do
  [ -e "$f" ] && KEEP_LIST+=("$f")
done
[ -d "$DATA_DIR/hostkeys" ] && KEEP_LIST+=("$DATA_DIR/hostkeys")
KEYS_TAR="$DEST/keys-$STAMP.tar.gz"
(umask 077; tar -czf "$KEYS_TAR" -C / "${KEEP_LIST[@]#/}")
KEYS_TAR="$(protect "$KEYS_TAR")"
ok "secret.key, session.key and SSH host keys -> $(basename "$KEYS_TAR")"

if [ "$WITH_CONFIGS" = 1 ] && [ -d "$DATA_DIR/backups" ]; then
  say "Optional: saved device configuration backups (--with-configs)"
  CONF_TAR="$DEST/device-configs-$STAMP.tar.gz"
  (umask 077; tar -czf "$CONF_TAR" -C "$DATA_DIR" backups)
  CONF_TAR="$(protect "$CONF_TAR")"
  ok "data/backups/ -> $(basename "$CONF_TAR") ($(du -h "$CONF_TAR" | cut -f1))"
fi

say "Housekeeping"
REMOVED="$(find "$DEST" -maxdepth 1 -type f \( \
  -name 'dbms-*.sql.gz' -o -name 'dbms-*.sql.gz.gpg' \
  -o -name 'radius-*.sql.gz' -o -name 'radius-*.sql.gz.gpg' \
  -o -name 'keys-*.tar.gz' -o -name 'keys-*.tar.gz.gpg' \
  -o -name 'device-configs-*.tar.gz' -o -name 'device-configs-*.tar.gz.gpg' \
  \) -mtime "+$KEEP_DAYS" -print -delete | wc -l)"
echo "  removed $REMOVED archive(s) older than $KEEP_DAYS day(s) from $DEST"

say "Result"
printf '  \033[1;32mDone.\033[0m Saved in %s:\n' "$DEST"
if [ -n "$GPG_TO" ]; then echo "  Encrypted for GPG key: $GPG_TO"
else printf '  \033[1;33mNot encrypted:\033[0m whoever copies these files can read every device password.\n  Set DBMS_DR_GPG_RECIPIENT (see the top of this script).\n'; fi
ls -lh "$DEST" | tail -n +2 | awk '{printf "    %s  %s\n", $5, $NF}'
cat <<EOF

  IMPORTANT: this only writes to $DEST, on THIS server. If this server or its disk is lost, this copy is
  lost with it. Copy $DEST to another machine or off-site storage regularly, for example:
    rsync -a $DEST/ user@backup-host:/path/to/dbms-dr/
  Add this script to root's crontab for a daily, unattended backup (see the comment at the top of this file).
EOF
