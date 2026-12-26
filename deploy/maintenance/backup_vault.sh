#!/usr/bin/env bash
# Disaster-recovery backup: dumps the "dbms" and "radius" PostgreSQL databases and copies the encryption /
# session keys into one timestamped set of files, so the whole system can be rebuilt if this server, its
# disk or its database is ever lost.
#
# This only WRITES to a local directory (default /var/backups/vault-dr). That copy is on the same disk as
# everything else, so it does NOT protect against losing this server. Use --for-transfer to prepare
# an encrypted set with configs, both databases, keys and a checksum manifest. Arrange a separate
# authenticated transfer of that set only. Never copy a mixed directory containing plaintext archives.
#
# What it saves:
#   - pg_dump of the "dbms" database (devices, jobs, logs, settings, users, audit trail)
#   - pg_dump of the "radius" database (RADIUS/AAA users, NAS clients), if RADIUS_DB_PASSWORD is set
#   - secret.key and session.key - WITHOUT secret.key every saved device password becomes permanently
#     unreadable (it cannot be "reset"; devices would need their passwords re-entered one by one)
#   - the SSH known_hosts / per-device host-key files, so a restored server does not re-accept every
#     device's host key as if it were seeing it for the first time
# Saved configurations (data/backups/) are included with --with-configs or --for-transfer only.
#
# Usage:  sudo bash /opt/vault/deploy/maintenance/backup_vault.sh [destination-dir] [--with-configs] [--allow-plaintext] [--for-transfer]
#         Reads DBMS_DB_* / RADIUS_DB_* / DBMS_DATA from /opt/vault/.env (ENV_FILE=... to use another file).
#         Keeps the newest DR_KEEP_DAYS (default 14) days of archives in the destination directory.
#
# Encryption is required unless --allow-plaintext explicitly permits unencrypted output.
# These files hold secret.key next to the database with the encrypted device
# passwords, so whoever gets a copy can read every device password. Set DBMS_DR_GPG_RECIPIENT (in .env or the
# environment) to a GPG key id / e-mail whose PUBLIC key is imported for root (sudo gpg --import key.asc):
# every file is then saved only as <name>.gpg. Keep the private key OFF this server; restore with
# gpg -d <file>.gpg > <file> on the machine that holds it.
#
# Run it daily from root's crontab for an automatic, unattended backup, for example:
#   0 3 * * * bash /opt/vault/deploy/maintenance/backup_vault.sh >> /var/log/dbms-dr-backup.log 2>&1
set -euo pipefail
umask 077

APP_DIR="${APP_DIR:-/opt/vault}"
ENV_FILE="${ENV_FILE:-$APP_DIR/.env}"
KEEP_DAYS="${DR_KEEP_DAYS:-14}"
STAMP="$(date +%Y%m%d-%H%M%S)"
WITH_CONFIGS=0
ALLOW_PLAINTEXT=0
FOR_TRANSFER=0
DEST=""
for a in "$@"; do
  case "$a" in
    --with-configs) WITH_CONFIGS=1 ;;
    --for-transfer) FOR_TRANSFER=1; WITH_CONFIGS=1 ;;
    --allow-plaintext) ALLOW_PLAINTEXT=1 ;;
    --*) echo "Unknown option: $a" >&2; exit 1 ;;
    *) DEST="$a" ;;
  esac
done
DEST="${DEST:-/var/backups/vault-dr}"

say()  { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
ok()   { printf '  \033[1;32mOK\033[0m    %s\n' "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

# Optional local handoff only. The collector never receives remote credentials.
validate_transfer() {
  [ "$ALLOW_PLAINTEXT" = 0 ] || die "--for-transfer cannot be combined with --allow-plaintext"
  [[ "$GPG_TO" =~ ^([A-Fa-f0-9]{40}|[A-Fa-f0-9]{64})$ ]] || die "Set the full existing recovery key fingerprint"
  [ -d "$DATA_DIR/backups" ] && [ ! -L "$DATA_DIR/backups" ] || die "Missing or linked backup directory"
  [ -s "$DATA_DIR/secret.key" ] && [ ! -L "$DATA_DIR/secret.key" ] || die "Missing or linked recovery key"
  [ -s "$DATA_DIR/session.key" ] && [ ! -L "$DATA_DIR/session.key" ] || die "Missing or linked session key"
  [ -d "$DATA_DIR/hostkeys" ] && [ ! -L "$DATA_DIR/hostkeys" ] || die "Missing or linked SSH trust directory"
  [ -n "$RAD_PASS" ] && [ "$RAD_PASS" != "change-me" ] || die "A transfer set requires both database dumps"
  command -v sha256sum >/dev/null || die "sha256sum is required for transfer manifests"
}

# Publish the completion marker last. Hash only the encrypted files belonging to this run.
publish_manifest() (
  cd -- "$DEST" || exit 1
  files=("${DBMS_SQL##*/}" "${RAD_SQL##*/}" "${KEYS_TAR##*/}" "${CONF_TAR##*/}")
  for file in "${files[@]}"; do
    [[ "$file" == *.gpg && -s "$file" && ! -L "$file" ]] || exit 1
  done
  temp="$(mktemp .vault-set.XXXXXXXX)" || exit 1
  trap 'rm -f -- "$temp"' EXIT
  sha256sum -- "${files[@]}" > "$temp" && ln -- "$temp" "vault-set-$STAMP.sha256"
)

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0"
[ -r "$ENV_FILE" ] || die "Cannot read $ENV_FILE (set ENV_FILE=/path/to/.env)"
command -v pg_dump >/dev/null || die "pg_dump is not installed (apt install postgresql-client)"

env_get() { grep -E "^$1=" "$ENV_FILE" | tail -n1 | cut -d= -f2- | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e 's/^["'\'']//' -e 's/["'\'']$//' || true; }
DATA_DIR="$(python3 -I -B "$APP_DIR/core/environment.py" "$APP_DIR" --env-file "$ENV_FILE" --data-dir)" \
  || die "Cannot safely determine the recovery data directory"
[ -e "$DATA_DIR/secret.key" ] || die "secret.key missing under $DATA_DIR. Check DBMS_DATA and APP_DIR."
GPG_TO="${DBMS_DR_GPG_RECIPIENT:-$(env_get DBMS_DR_GPG_RECIPIENT)}"
RAD_PASS="$(env_get RADIUS_DB_PASSWORD)"
if [ "$FOR_TRANSFER" = 1 ]; then validate_transfer; fi
if [ -n "$GPG_TO" ]; then
  command -v gpg >/dev/null || die "DBMS_DR_GPG_RECIPIENT is set but gpg is not installed (apt install gnupg)"
  gpg --batch --list-keys -- "$GPG_TO" >/dev/null 2>&1 \
    || die "No GPG public key for '$GPG_TO' in root's keyring (sudo gpg --import key.asc); nothing was saved"
elif [ "$ALLOW_PLAINTEXT" != 1 ]; then
  die "Set DBMS_DR_GPG_RECIPIENT to an existing recovery key or explicitly pass --allow-plaintext on protected storage. No dumps created."
fi

# Pipe the producer into encryption. Publish only a complete archive and never
# stage an unencrypted database or key archive when encryption is configured.
archive() {
  local target="$1" tmp
  shift
  if [ -n "$GPG_TO" ]; then target="$target.gpg"; fi
  tmp="$(mktemp "$DEST/.vault-dr.XXXXXXXX")" || return 1
  if "$@" | {
    if [ -n "$GPG_TO" ]; then
      gpg --batch --trust-model always --encrypt --recipient "$GPG_TO" --output -
    else
      cat
    fi
  } > "$tmp" && ln -- "$tmp" "$target"; then
    rm -f -- "$tmp"
    echo "$target"
  else
    rm -f -- "$tmp"
    die "Could not create $(basename "$target"). Check the producer, encryption and destination."
  fi
}

mkdir -p "$DEST"; chmod 700 "$DEST"
# passwords go into a private temp file (PGPASSFILE), never on the command line
. "$(cd "$(dirname "$0")" && pwd)/../lib/pg.sh"

say "1. Database dumps"
pg_login DBMS "$ENV_FILE" || exit 1
DBMS_SQL="$DEST/dbms-$STAMP.sql.gz"
DBMS_SQL="$(archive "$DBMS_SQL" pg_dump_stream)"
ok "$PG_DB -> $(basename "$DBMS_SQL") ($(du -h "$DBMS_SQL" | cut -f1))"

if [ -n "$RAD_PASS" ] && [ "$RAD_PASS" != "change-me" ]; then
  pg_login RADIUS "$ENV_FILE" || exit 1
  RAD_SQL="$DEST/radius-$STAMP.sql.gz"
  RAD_SQL="$(archive "$RAD_SQL" pg_dump_stream)"
  ok "$PG_DB -> $(basename "$RAD_SQL") ($(du -h "$RAD_SQL" | cut -f1))"
else
  echo "  RADIUS_DB_PASSWORD is not configured in $ENV_FILE; skipping the radius database dump."
fi

say "2. Encryption keys and SSH host keys"
KEEP_LIST=()
for f in "$DATA_DIR/secret.key" "$DATA_DIR/secret.key.old" "$DATA_DIR/session.key" "$DATA_DIR/known_hosts"; do
  [ -e "$f" ] && KEEP_LIST+=("$f")
done
[ -d "$DATA_DIR/hostkeys" ] && KEEP_LIST+=("$DATA_DIR/hostkeys")
KEYS_TAR="$DEST/keys-$STAMP.tar.gz"
KEYS_TAR="$(archive "$KEYS_TAR" tar -czf - -C / "${KEEP_LIST[@]#/}")"
ok "secret.key, session.key and SSH host keys -> $(basename "$KEYS_TAR")"

if [ "$WITH_CONFIGS" = 1 ] && [ -d "$DATA_DIR/backups" ]; then
  say "Optional: saved device configuration backups (--with-configs)"
  CONF_TAR="$DEST/device-configs-$STAMP.tar.gz"
  CONF_TAR="$(archive "$CONF_TAR" tar -czf - -C "$DATA_DIR" backups)"
  ok "data/backups/ -> $(basename "$CONF_TAR") ($(du -h "$CONF_TAR" | cut -f1))"
fi

if [ "$FOR_TRANSFER" = 1 ]; then
  publish_manifest || die "Transfer manifest incomplete. Do not copy this set."
  ok "Encrypted set staged locally: vault-set-$STAMP.sha256. Independent transfer still required."
fi

say "Housekeeping"
REMOVED="$(find "$DEST" -maxdepth 1 -type f \( \
  -name 'vault-set-*.sha256' -o -name 'dbms-*.sql.gz' -o -name 'dbms-*.sql.gz.gpg' \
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
  lost with it. Transfer only a completed encrypted set to independently controlled off-site storage.
  Do not copy this entire directory: older runs may include unencrypted archives.
  Add this script to root's crontab for a daily, unattended backup (see the comment at the top of this file).
EOF
