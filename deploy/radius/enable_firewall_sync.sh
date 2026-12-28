#!/usr/bin/env bash
# RADIUS ports (UDP 1812, 1813) open in the firewall ONLY for the devices on RADIUS / AAA -> NAS Clients.
# After this, adding a device on NAS Clients opens RADIUS for its address at once, and removing it closes
# it again. Everything else on the internet can no longer reach FreeRADIUS at all.
#
# Usage:  sudo bash /opt/vault/deploy/radius/enable_firewall_sync.sh      (safe to run again)
#
# Security: the sync script is installed root-owned in /usr/local/sbin (outside the application folder,
# which the app's own user can write), and sudo lets the app run exactly that file with NO arguments.
# The script reads the addresses itself from the database, so the web application can never pick a rule.
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/vault}"; ENV_FILE="${ENV_FILE:-$APP_DIR/.env}"
SRC="$APP_DIR/deploy/radius/vault-radius-firewall"
DEST=/usr/local/sbin/vault-radius-firewall
SUDOERS=/etc/sudoers.d/vault-firewall
ok()   { printf '\033[1;32m OK\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0"
[ -f "$SRC" ] || die "$SRC not found (install the new package first)"
[ -f "$ENV_FILE" ] || die "$ENV_FILE not found"
command -v python3 >/dev/null || die "python3 is needed"
source "$APP_DIR/deploy/lib/syslog.sh"
policy="$(syslog_config "$ENV_FILE")" || die "invalid syslog configuration in $ENV_FILE"
read -r SPORT SYSLOG_UDP <<< "$policy"
SVC_USER="${SVC_USER:-$(stat -c %G "$ENV_FILE")}"   # group: .env is root:<service user> 640
id "$SVC_USER" >/dev/null 2>&1 || die "user $SVC_USER not found"

# RADIUS database login from .env (read as text, never executed), copied into a root-only file so the
# sync script never depends on a file the app's own user can change
envv() { { grep -E "^$1=" "$ENV_FILE" || true; } | tail -n1 | cut -d= -f2- | tr -d '\r' | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e "s/^[\"'](.*)[\"']$/\1/"; }
RDB="$(envv RADIUS_DB_NAME)";      RDB="${RDB:-radius}"
RUSER="$(envv RADIUS_DB_USER)";    RUSER="${RUSER:-radius}"
RPASS="$(envv RADIUS_DB_PASSWORD)"
RHOST="$(envv RADIUS_DB_HOST)";    RHOST="${RHOST:-localhost}"
RPORT="$(envv RADIUS_DB_PORT)";    RPORT="${RPORT:-5432}"
RSSL="$(envv RADIUS_DB_SSLMODE)";  RSSL="${RSSL:-prefer}"
[[ "$RDB" =~ ^[A-Za-z0-9_]+$ ]]       || die "RADIUS_DB_NAME in $ENV_FILE is not a plain database name"
[[ "$RUSER" =~ ^[A-Za-z0-9_.@-]+$ ]]  || die "RADIUS_DB_USER in $ENV_FILE has unexpected characters"
[[ "$RHOST" =~ ^[A-Za-z0-9_.:-]+$ ]]  || die "RADIUS_DB_HOST in $ENV_FILE has unexpected characters"
[[ "$RPORT" =~ ^[0-9]+$ ]]            || die "RADIUS_DB_PORT in $ENV_FILE is not a number"
[[ "$RSSL" =~ ^(disable|allow|prefer|require|verify-ca|verify-full)$ ]] || die "RADIUS_DB_SSLMODE in $ENV_FILE is not a libpq sslmode"
[ -n "$RPASS" ] || die "RADIUS_DB_PASSWORD is empty in $ENV_FILE"
command -v psql >/dev/null || die "the PostgreSQL client is needed (apt install postgresql-client)"

# root-only: the libpq connection (no password) and a .pgpass file with the password
CNF_DIR=/etc/vault; CONN="$CNF_DIR/radius-firewall.conn"; PASS="$CNF_DIR/radius-firewall.pgpass"
install -d -m 700 -o root -g root "$CNF_DIR"
tmp="$(mktemp)"; chmod 600 "$tmp"
printf 'host=%s port=%s dbname=%s user=%s sslmode=%s connect_timeout=10\n' "$RHOST" "$RPORT" "$RDB" "$RUSER" "$RSSL" > "$tmp"
install -m 600 -o root -g root "$tmp" "$CONN"
esc="${RPASS//\\/\\\\}"; esc="${esc//:/\\:}"                  # .pgpass escaping
printf '%s:%s:%s:%s:%s\n' "$RHOST" "$RPORT" "$RDB" "$RUSER" "$esc" > "$tmp"
install -m 600 -o root -g root "$tmp" "$PASS"; rm -f "$tmp"
if PGPASSFILE="$PASS" psql -X -q -t -A -d "$(cat "$CONN")" -c "SELECT COUNT(*) FROM nas" >/dev/null 2>&1; then
  ok "the sync can read NAS (database '$RDB' as '$RUSER')"
elif runuser -u postgres -- psql -X -q -t -A -d "$RDB" -c "SELECT COUNT(*) FROM nas" >/dev/null 2>&1; then
  rm -f "$CONN" "$PASS"; ok "the sync can read NAS (database '$RDB' as the postgres superuser)"
else
  rm -f "$CONN" "$PASS"
  die "cannot read the nas table of database '$RDB' with the RADIUS_DB_* settings in $ENV_FILE (nothing was changed)"
fi

# 1. the sync script, root-owned
# Embed the shared library in the helper; sudo never loads application-owned code at runtime.
tmp="$(mktemp)"
sed -e "s/@RADIUS_DB@/$RDB/" -e "s/@SYSLOG_PORT@/$SPORT/" -e "s/@SYSLOG_UDP@/$SYSLOG_UDP/" \
    -e "/^# @SYSLOG_FUNCTIONS@$/r $APP_DIR/deploy/lib/syslog.sh" "$SRC" > "$tmp"
install -m 755 -o root -g root "$tmp" "$DEST"; rm -f "$tmp"
ok "installed $DEST"

# 2. sudo permission for exactly that file, without arguments ("" = no arguments allowed)
tmp="$(mktemp)"; printf '# BdREN VAULT: keep RADIUS open in ufw only for NAS (deploy/radius/enable_firewall_sync.sh)\n%s ALL=(root) NOPASSWD: %s ""\n' "$SVC_USER" "$DEST" > "$tmp"
visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "sudoers check failed; nothing changed"; }
install -m 440 -o root -g root "$tmp" "$SUDOERS"; rm -f "$tmp"
ok "the app ($SVC_USER) may run the sync after NAS changes"

# 3. tell the app to run it
if grep -qE '^RADIUS_FIREWALL_CMD=' "$ENV_FILE"; then
  sed -i "s|^RADIUS_FIREWALL_CMD=.*|RADIUS_FIREWALL_CMD=sudo -n $DEST|" "$ENV_FILE"
else
  printf 'RADIUS_FIREWALL_CMD=sudo -n %s\n' "$DEST" >> "$ENV_FILE"
fi
ok "firewall sync helper installed"
if systemctl is-active --quiet vault; then
  systemctl restart vault || die "could not restart the application"
fi
# install.sh may need to turn on UFW after this helper is installed. It performs its own
# explicit reconciliation and final verification after firewall activation and syslog setup.
if [ "${SETUP_FIREWALL_NO_SYNC:-0}" = 1 ]; then
  ok "firewall reconciliation deferred to the installer"
  exit 0
fi
"$DEST" || die "Firewall sync did not complete. Check ufw status and the NAS list before relying on these rules."
ok "managed NAS rules synchronized. Review any other allow rules separately."
