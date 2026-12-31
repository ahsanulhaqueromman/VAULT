#!/usr/bin/env bash
# =====================================================================================================
#  VAULT - ONE command to install or update (Ubuntu / Debian)
#
#     1. get the code:  git clone <your-repo> dbms      (or unzip the release package)
#     2. sudo bash dbms/deploy/install.sh
#
#  A fresh clone has NO secrets in it (.env and data/ are git-ignored). This script asks for the few
#  things it needs - the browser address, the database password (press Enter to generate one) and the
#  first administrator - then installs Python packages, PostgreSQL and the application database, FreeRADIUS
#  with its PostgreSQL database, the service and everything else. Nothing to edit by hand.
#  Existing server: keeps .env, the database, the backups (data/) and the logs; replaces the program
#  files exactly (old leftover files are removed, so no stale migrations), migrates the database and
#  restarts. If the database migration fails, the previous version is put back automatically.
#
#  Also done automatically when it applies: RADIUS tables + "which device" login logging, the sudo rule
#  that lets the app restart FreeRADIUS, the nginx lines that pass the real visitor IP, and the syslog
#  receiver for Session Log (vault-syslog, UDP 514 open only for NAS Clients).
#  One command, one click: on a fresh install it asks its few questions once, all together at the
#  start, then installs the whole project without stopping again.
#  Safe to run again at any time. Options: --yes (no questions; defaults everywhere)
#  HTTPS opt-in: VAULT_HTTPS_MODE=trusted-ip|trusted-domain, VAULT_HTTPS_ADDRESS, VAULT_HTTPS_EMAIL,
#  VAULT_HTTPS_ACCEPT_TOS=1. Existing installations are left unchanged unless trusted mode is requested.
#  VAULT_STRICT_DEPLOY=1 also fails final verification on Django deployment warnings.
# =====================================================================================================
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/vault}"; export APP_DIR      # also used by the helper scripts in deploy/radius
SVC_USER="${SVC_USER:-vault}"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSUME_YES=0; [ "${1:-}" = "--yes" ] && ASSUME_YES=1
STAMP="$(date +%Y%m%d-%H%M%S)"
BACKUP_ROOT="/var/backups/vault"
LOG="/var/log/dbms-install-$STAMP.log"

c_b='\033[1;34m'; c_g='\033[1;32m'; c_y='\033[1;33m'; c_r='\033[1;31m'; c_0='\033[0m'
step() { printf "\n${c_b}==> %s${c_0}\n" "$*"; }
ok()   { printf "${c_g}  ✓${c_0} %s\n" "$*"; }
warn() { printf "${c_y}  !${c_0} %s\n" "$*"; }
die()  { printf "\n${c_r}ERROR:${c_0} %s\n(full log: %s)\n" "$*" "$LOG" >&2; exit 1; }
ask()  { # ask "Question" "default" -> echo answer
  local q="$1" d="${2:-}" a=""
  if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then echo "$d"; return; fi
  read -r -p "  $q${d:+ [$d]}: " a || true; echo "${a:-$d}"; }
ask_secret() {
  local q="$1" a="" b=""
  while :; do
    read -r -s -p "  $q: " a; echo >&2
    [ "${#a}" -ge 12 ] || { echo "  Use at least 12 characters." >&2; continue; }
    read -r -s -p "  Type it again: " b; echo >&2
    [ "$a" = "$b" ] && { echo "$a"; return; } || echo "  The two entries are different." >&2
  done; }
gen_password() { head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32; }
ask_db_password() { # the password the user chooses for the database, or a strong generated one when left empty
  local a="" b=""
  if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then gen_password; return; fi
  while :; do
    read -r -s -p "  Database password (press Enter to generate a strong one): " a; echo >&2
    [ -z "$a" ] && { gen_password; return; }
    if ! printf '%s' "$a" | grep -qE '^[A-Za-z0-9._@%+=-]{8,}$'; then
      echo "  Use at least 8 of: letters, digits and . _ @ % + = -  (or press Enter to generate one)." >&2; continue
    fi
    read -r -s -p "  Type it again: " b; echo >&2
    [ "$a" = "$b" ] && { printf '%s' "$a"; return; } || echo "  The two entries are different." >&2
  done; }
# same rules as the app's .env loader (config/settings.py): quotes removed, " #..." is a comment
env_get() { [ -f "$APP_DIR/.env" ] && grep -E "^$1=" "$APP_DIR/.env" | tail -n1 | cut -d= -f2- | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e 's/^["'\'']//' -e 's/["'\'']$//' || true; }
env_set() { # env_set KEY VALUE  (replace the line, or append it; escapes sed replacement metacharacters)
  local esc; esc="$(printf '%s' "$2" | sed -e 's/[\\&|]/\\&/g')"
  if grep -qE "^$1=" "$APP_DIR/.env"; then sed -i "s|^$1=.*|$1=$esc|" "$APP_DIR/.env"
  else printf '%s=%s\n' "$1" "$2" >> "$APP_DIR/.env"; fi; }
browser_address() { # stdout: safe hostname or bracketed IP literal (for Host and URLs)
  python3 -I -B - "$1" <<'PYADDR'
import ipaddress
import re
import sys
value = sys.argv[1].lower()
if value.startswith("[") and value.endswith("]"):
    value = value[1:-1]
try:
    addr = ipaddress.ip_address(value)
    if "%" in value:
        raise ValueError("scoped address")
    print(f"[{addr}]" if addr.version == 6 else str(addr))
except ValueError:
    if len(value) > 253 or not re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", value):
        sys.exit("Invalid browser address: use a hostname or IP without a scheme, path or port.")
    if re.fullmatch(r"[0-9.]+", value):
        sys.exit("Invalid numeric IP address.")
    print(value)
PYADDR
}
as_app() { sudo -u "$SVC_USER" -H "$@"; }
py() { as_app "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" "$@"; }
APT_UPDATED=0
apt_wait() {
  local waited=0 locks=(/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock)
  command -v fuser >/dev/null 2>&1 || return 0
  while fuser "${locks[@]}" >/dev/null 2>&1; do
    if [ "$waited" -eq 0 ]; then
      warn "another package manager (e.g. unattended-upgrades) is running; waiting for it to finish..."
    fi
    if [ "$waited" -ge 300 ]; then
      warn "timed out waiting for the apt/dpkg lock after 300s"
      return 1
    fi
    sleep 3; waited=$((waited + 3))
  done
}
apt_update_once() {
  if [ "$APT_UPDATED" = 1 ]; then return 0; fi
  local i=0 out=""
  while :; do
    apt_wait || return 1
    if out="$(apt-get -o DPkg::Lock::Timeout=300 update -qq 2>&1)"; then
      APT_UPDATED=1; return 0
    fi
    if printf '%s' "$out" | grep -qiE 'could not get lock|unable to acquire.*lock|lock.*is held' && [ "$i" -lt 60 ]; then
      if [ "$i" -eq 0 ]; then warn "waiting for apt lock to clear..."; fi
      sleep 5; i=$((i + 1)); continue
    fi
    printf '%s\n' "$out" >&2
    return 1
  done
}
apt_install() {
  apt_update_once || return 1
  apt_wait || return 1
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "$@" >/dev/null
}

ufw_state() {
  local status state_lines
  if ! command -v ufw >/dev/null 2>&1; then echo unavailable; return; fi
  if ! status="$(LC_ALL=C ufw status 2>/dev/null)"; then echo unknown; return; fi
  state_lines="$(grep -xE "Status: (active|inactive)" <<< "$status" || true)"
  case "$state_lines" in
    "Status: active") echo active;;
    "Status: inactive") echo inactive;;
    *) echo unknown;;
  esac
}
sync_managed_radius_firewall() { /usr/local/sbin/vault-radius-firewall; }

[ "$(id -u)" -eq 0 ] || { echo "Run it with sudo:  sudo bash $0"; exit 1; }
[ -f "$SRC/manage.py" ] || die "Run this script from inside the unpacked package (manage.py not found next to deploy/)."
mkdir -p "$(dirname "$LOG")"; : > "$LOG"; chmod 600 "$LOG"
# Private scratch folder (mode 700): root never writes to a guessable /tmp/<name>.<pid> that a local user
# could pre-create, because files from here are copied into /etc/sudoers.d and the FreeRADIUS site config.
WORK="$(mktemp -d /tmp/vault-install.XXXXXXXX)"; trap 'rm -rf "$WORK"' EXIT
exec > >(tee -a "$LOG") 2>&1

# An existing installation has both .env and a systemd unit; .env alone can be left behind by an
# interrupted first-time install (e.g. apt lock error before PostgreSQL/FreeRADIUS/nginx finished).
MODE=install
if [ -f "$APP_DIR/.env" ] && { [ -f /etc/systemd/system/vault.service ] || [ -f /etc/systemd/system/dbms.service ]; }; then
  MODE=update
fi
# Once UFW is known active, it must still be active at final verification.
UFW_EXPECT_ACTIVE=0
if [ "$(ufw_state)" = active ]; then UFW_EXPECT_ACTIVE=1; fi
printf "${c_b}VAULT - %s${c_0}\n" "$([ $MODE = install ] && echo "new installation in $APP_DIR" || echo "update of $APP_DIR")"

# ---- 0. one-command install: ask everything once, up front, then install without stopping ----------
# For a brand-new install on a real terminal we collect every answer here. After this, the whole
# project (database, Python, FreeRADIUS, nginx/HTTPS, service) installs on its own, no more prompts.
# Each answer falls back to its old inline question when this block is skipped (update, --yes, no TTY,
# or an existing .env), so nothing else changes.
PRE_ADDR=""; PRE_DB_PASS=""; PRE_ADMIN_USER=""; PRE_ADMIN_PASS=""
PRE_WANT_RADIUS=""; PRE_WANT_HTTPS=""; PRE_WANT_UFW=""
HTTPS_MODE="${VAULT_HTTPS_MODE:-}"
HTTPS_ADDRESS="${VAULT_HTTPS_ADDRESS:-}"
HTTPS_EMAIL="${VAULT_HTTPS_EMAIL:-}"
HTTPS_ACCEPT_TOS="${VAULT_HTTPS_ACCEPT_TOS:-0}"
choose_https() {
  if [ -z "$HTTPS_MODE" ]; then
    HTTPS_MODE="$(ask "HTTPS: self-signed (browser warning), trusted-ip, trusted-domain, off" "self-signed")"
  fi
  case "$HTTPS_MODE" in
    self-signed|off) ;;
    trusted-ip|trusted-domain)
      if [ -z "$HTTPS_ADDRESS" ]; then
        HTTPS_ADDRESS="$(ask "Public IP address or DNS hostname for the trusted certificate" "$PRE_ADDR")"
      fi
      if [ -z "$HTTPS_EMAIL" ]; then HTTPS_EMAIL="$(ask "Contact email for Let's Encrypt" "")"; fi
      if [ "$HTTPS_ACCEPT_TOS" != 1 ] && [ "$(ask "Accept Let's Encrypt subscriber agreement (https://letsencrypt.org/repository/)? (y/n)" "n")" = y ]; then
        HTTPS_ACCEPT_TOS=1
      fi
      ;;
    *) die "Invalid HTTPS mode; choose self-signed, trusted-ip, trusted-domain, or off.";;
  esac
  if [ "$HTTPS_MODE" = off ]; then PRE_WANT_HTTPS=n; else PRE_WANT_HTTPS=y; fi
}

if [ "$MODE" = install ] && [ "$ASSUME_YES" != 1 ] && [ -t 0 ] && [ ! -f "$APP_DIR/.env" ]; then
  step "A few questions (asked once; then the whole install runs on its own)"
  ip_guess="$(hostname -I 2>/dev/null | awk '{print $1}')"
  PRE_ADDR="$(ask "Address people type in the browser (IP or domain)" "${ip_guess:-127.0.0.1}")"
  PRE_DB_PASS="$(ask_db_password)"
  PRE_ADMIN_USER="$(ask "Administrator username" "admin")"
  PRE_ADMIN_PASS="$(ask_secret "Administrator password (12+ characters)")"
  if [ "$(ask "Install FreeRADIUS (RADIUS / AAA logins for your network devices)? (y/n)" "y")" = y ]; then PRE_WANT_RADIUS=y; else PRE_WANT_RADIUS=n; fi
  choose_https
  if [ "$(ask "Turn on the ufw firewall? SSH, the web and RADIUS stay open; everything else is blocked (y/n)" "y")" = y ]; then PRE_WANT_UFW=y; else PRE_WANT_UFW=n; fi
  ok "Thank you. Installing the whole project now - no more questions."
fi

# Non-interactive or resumed fresh install: default to the existing self-signed behavior.
# An update without an explicit HTTPS mode preserves the installed certificates and site.
if [ -z "$PRE_WANT_HTTPS" ] && { [ "$MODE" = install ] || [ -n "$HTTPS_MODE" ]; }; then choose_https; fi
TRUSTED_HTTPS=0
case "$HTTPS_MODE" in
  trusted-ip|trusted-domain)
    TRUSTED_HTTPS=1
    [ -n "$HTTPS_ADDRESS" ] && [ -n "$HTTPS_EMAIL" ] && [ "$HTTPS_ACCEPT_TOS" = 1 ] \
      || die "Trusted HTTPS requires address, email and explicit Let's Encrypt agreement. Set VAULT_HTTPS_ADDRESS, VAULT_HTTPS_EMAIL and VAULT_HTTPS_ACCEPT_TOS=1 for unattended installs."
    ;;
esac

# ---- 1. system packages --------------------------------------------------------------------------
step "System packages"
need=()
for p in python3 python3-venv python3-pip rsync curl fping; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
if [ ${#need[@]} -gt 0 ]; then
  apt_install "${need[@]}" || die "Could not install ${need[*]}"
  ok "installed: ${need[*]}"
else ok "already installed"; fi
# Django 5.2 needs Python 3.10 or newer: Ubuntu 22.04 / Debian 12 and everything after them; 20.04 / Debian 11 are too old
if [ "$(python3 -c 'import sys; print(1 if sys.version_info >= (3, 10) else 0)' 2>/dev/null || echo 0)" != 1 ]; then
  die "This server has Python $(python3 -V 2>&1 | awk '{print $2}'); VAULT needs Python 3.10 or newer (Ubuntu 22.04 / Debian 12 or later)."
fi
if [ "$TRUSTED_HTTPS" = 1 ]; then
  step "Trusted HTTPS prerequisites"
  python3 -I -B "$SRC/deploy/lib/trusted_https.py" "${HTTPS_MODE#trusted-}" "$HTTPS_ADDRESS" \
    --email "$HTTPS_EMAIL" --agree-tos --validate-only || die "Invalid trusted HTTPS request; no network settings changed."
  if [ "$HTTPS_MODE" = trusted-domain ] && ! command -v certbot >/dev/null 2>&1 && [ ! -x /snap/bin/certbot ]; then
    apt_install certbot || die "Could not install Certbot from the operating-system repository."
  fi
  python3 -I -B "$SRC/deploy/lib/trusted_https.py" "${HTTPS_MODE#trusted-}" "$HTTPS_ADDRESS" \
    --email "$HTTPS_EMAIL" --agree-tos --check-only || die "Trusted HTTPS prerequisites failed. Existing TLS was not modified."
  warn "Port 80 must be publicly reachable for ACME and port 443 for HTTPS. Ensure DNS/public routing and firewall policy are ready."
fi
id "$SVC_USER" >/dev/null 2>&1 || { useradd --system --home-dir "$APP_DIR" --shell /usr/sbin/nologin "$SVC_USER"; ok "created system user $SVC_USER"; }

# ---- 2. program files -----------------------------------------------------------------------------
step "Program files"
mkdir -p "$APP_DIR" "$BACKUP_ROOT"; chmod 700 "$BACKUP_ROOT"
# the data folder (backups, secret.key, sessions, SSH host keys) is never touched, also when .env moves it
# somewhere else inside the program folder with DBMS_DATA
APP_DIR="$(cd "$APP_DIR" && pwd -P)"
SRC="$(cd "$SRC" && pwd -P)"
[ "$APP_DIR" != / ] || die "Refusing to update the filesystem root"
rel="$(python3 -I -B "$SRC/core/environment.py" "$APP_DIR")" || die "Cannot safely determine DBMS_DATA. No files synchronized."
KEEP_TOP=data
KEEP=(--exclude='/data'); TAR_KEEP=(--exclude=./data)
if [ -n "$rel" ] && [ "$rel" != data ]; then
  KEEP_TOP="${rel%%/*}"
  # Protect ancestors too. A source file replacing a parent directory must never remove storage.
  [ ! -e "$SRC/$KEEP_TOP" ] || [ "$SRC" = "$APP_DIR" ] || die "DBMS_DATA overlaps a release path: $KEEP_TOP"
  KEEP+=(--exclude="/$KEEP_TOP"); TAR_KEEP+=(--exclude="./$KEEP_TOP")
  ok "data folder $APP_DIR/$rel is kept as it is"
fi
CODE_BACKUP=""
if [ "$MODE" = update ]; then
  CODE_BACKUP="$BACKUP_ROOT/code-$STAMP.tar.gz"
  tar -C "$APP_DIR" --exclude=./.venv "${TAR_KEEP[@]}" --exclude=./logs --exclude=./staticfiles \
      --exclude='*/__pycache__' -czf "$CODE_BACKUP" . && ok "previous version saved: $CODE_BACKUP"
fi
if [ "$SRC" != "$APP_DIR" ]; then
  # exact copy of the program: files that no longer exist in the package are removed (no stale migrations);
  # .env, data/ (database, backups, keys), logs/ and the Python environment are never touched.
  # __pycache__ is never copied but not protected either, so a folder that left the package goes together with its
  # __pycache__ ("cannot delete non-empty directory" otherwise); compileall below writes the caches again.
  rsync -a --delete \
    --exclude='/.env' "${KEEP[@]}" --exclude='/logs/' --exclude='/.venv/' --exclude='/staticfiles/' \
    --filter='-s __pycache__/' --exclude='/.git/' \
    "$SRC/" "$APP_DIR/"
  ok "program files updated from $SRC"
else warn "running from $APP_DIR itself: files left as they are"; fi
mkdir -p "$APP_DIR/data" "$APP_DIR/logs" "$APP_DIR/staticfiles"
# Program files and the Python environment belong to root, so a break-in through the web application cannot
# rewrite the code it runs (and keep that access after a restart). The service writes only its data folder,
# logs/ and staticfiles/; .env is readable by it (root:<service user> 640) but not writable.
set_owners() {
  find "$APP_DIR" -mindepth 1 -maxdepth 1 ! -name data ! -name logs ! -name staticfiles ! -name .env \
       ${KEEP_TOP:+! -name "$KEEP_TOP"} -exec chown -R root:root {} +
  chown root:root "$APP_DIR"
  chown -R "$SVC_USER:$SVC_USER" "$APP_DIR/data" "$APP_DIR/logs" "$APP_DIR/staticfiles"
  if [ -n "${rel:-}" ] && [ -d "$APP_DIR/$rel" ]; then chown -R "$SVC_USER:$SVC_USER" "$APP_DIR/$rel"; fi
  if [ -f "$APP_DIR/.env" ]; then chown "root:$SVC_USER" "$APP_DIR/.env"; chmod 640 "$APP_DIR/.env"; fi
}
rollback() {
  [ -n "$CODE_BACKUP" ] || return 0
  warn "putting the previous version back"
  find "$APP_DIR" -mindepth 1 -maxdepth 1 ! -name .env ! -name data ! -name "${KEEP_TOP:-data}" ! -name logs ! -name staticfiles ! -name .venv -exec rm -rf {} +
  mkdir -p "$APP_DIR/staticfiles"
  tar -C "$APP_DIR" -xzf "$CODE_BACKUP"; set_owners
  systemctl restart vault 2>/dev/null || true
  warn "previous version restored and restarted"
}

# ---- 3. settings (.env) ---------------------------------------------------------------------------
step "Settings (.env)"
if [ ! -f "$APP_DIR/.env" ]; then
  ip_guess="$(hostname -I 2>/dev/null | awk '{print $1}')"
  addr="${PRE_ADDR}"; [ -n "$addr" ] || addr="$(ask "Address people type in the browser (IP or domain)" "${ip_guess:-127.0.0.1}")"
  addr="$(browser_address "$addr")" || die "Invalid browser address; no nginx configuration changed."
  cp "$APP_DIR/.env.example" "$APP_DIR/.env"
  env_set DJANGO_ALLOWED_HOSTS "localhost,127.0.0.1,$addr"
  env_set DJANGO_CSRF_TRUSTED_ORIGINS "https://$addr,http://$addr"
  ok "created .env for $addr"
else ok "kept the existing .env"; fi
# a .env edited on Windows carries CR line endings that break shell reads of its values; strip them
sed -i 's/\r$//' "$APP_DIR/.env" 2>/dev/null || true

# database (PostgreSQL on this server) for a new installation
env_set DBMS_DB_ENGINE postgresql                 # VAULT uses PostgreSQL only
pg_ensure_server() {  # the local PostgreSQL server and client
  if ! command -v psql >/dev/null 2>&1 || ! systemctl list-unit-files 2>/dev/null | grep -qE '^postgresql(@.*)?\.service'; then
    if [ -z "$PRE_ADDR" ] && [ "$(ask "No PostgreSQL server found. Install PostgreSQL on this server? (y/n)" "y")" != y ]; then die "Set DBMS_DB_* in $APP_DIR/.env for your PostgreSQL server, then run this script again."; fi
    apt_install postgresql postgresql-client || die "Could not install PostgreSQL"
    systemctl enable --now postgresql >/dev/null
    ok "PostgreSQL installed"
  fi
}
pg_create() {  # pg_create DB ROLE PASSWORD: login role + database owned by it (values are quoted by psql, never spliced)
  runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -v db="$1" -v role="$2" -v pass="$3" <<'SQL'
SELECT format('CREATE ROLE %I LOGIN', :'role') WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role') \gexec
SELECT format('ALTER ROLE %I WITH LOGIN PASSWORD %L', :'role', :'pass') \gexec
SELECT format('CREATE DATABASE %I OWNER %I ENCODING ''UTF8'' TEMPLATE template0', :'db', :'role')
 WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = :'db') \gexec
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'db') \gexec
SQL
}
  DB_PASS="$(env_get DBMS_DB_PASSWORD)"
  if [ -z "$DB_PASS" ] || [ "$DB_PASS" = "change-me" ]; then
    pg_ensure_server
    DB_NAME="$(env_get DBMS_DB_NAME)"; DB_NAME="${DB_NAME:-dbms}"; DB_USER="$(env_get DBMS_DB_USER)"; DB_USER="${DB_USER:-dbms}"
    DB_PASS="${PRE_DB_PASS:-$(ask_db_password)}"
    pg_create "$DB_NAME" "$DB_USER" "$DB_PASS" || die "Could not create the database as the postgres superuser (run: sudo -u postgres psql)."
    env_set DBMS_DB_NAME "$DB_NAME"; env_set DBMS_DB_USER "$DB_USER"
    env_set DBMS_DB_PASSWORD "$DB_PASS"; env_set DBMS_DB_HOST 127.0.0.1; env_set DBMS_DB_PORT 5432
    ok "database '$DB_NAME' ready (password stored in .env)"
  fi
chown "root:$SVC_USER" "$APP_DIR/.env"; chmod 640 "$APP_DIR/.env"

# ---- 4. Python environment ------------------------------------------------------------------------
step "Python environment"
# After an Ubuntu / Debian release upgrade the system Python changes (for example 3.10 -> 3.12) and the old
# environment can no longer load its packages. If it cannot import Django with the server's current Python, build
# it again: only .venv is replaced, .env, data/ and the databases are not touched.
if [ -d "$APP_DIR/.venv" ]; then
  sys_py="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
  if ! "$APP_DIR/.venv/bin/python" -c "import sys, django; assert '%d.%d' % sys.version_info[:2] == '$sys_py'" >/dev/null 2>&1; then
    warn "the Python environment does not match this server's Python $sys_py (system upgrade?): rebuilding it"
    rm -rf "$APP_DIR/.venv"
  fi
fi
[ -x "$APP_DIR/.venv/bin/python" ] || python3 -m venv "$APP_DIR/.venv"
"$APP_DIR/.venv/bin/pip" install -q --upgrade pip >/dev/null
"$APP_DIR/.venv/bin/pip" install -q -r "$APP_DIR/requirements.txt" || { rollback; die "Installing the Python packages failed."; }
ok "packages installed"
# compiled once by root: the service cannot write __pycache__ in the root-owned program folder
"$APP_DIR/.venv/bin/python" -m compileall -q -x '/(\.venv|data|staticfiles|logs)/' "$APP_DIR" >/dev/null 2>&1 || true
set_owners
# program files unpacked from a zip made on Windows can arrive writable by every account: take that away
chmod -R go-w "$APP_DIR"
chmod 700 "$APP_DIR/data"

# ---- 5. database tables ---------------------------------------------------------------------------
step "Database"
# leftovers of other builds are reported, never deleted silently (rsync above already removed them from the code)
if ! py migrate --noinput; then
  rollback; die "The database update failed, so the previous version was restored. Send the log above to support."
fi
ok "database is up to date"
if [ "$(py shell -c 'from django.contrib.auth import get_user_model; print(get_user_model().objects.exists())' 2>/dev/null | tail -n1)" != "True" ]; then
  if [ "$ASSUME_YES" = 1 ] || [ ! -t 0 ]; then
    # Not "open /setup": through nginx the request carries X-Forwarded-For, and the setup page refuses any
    # request that is not from the server itself (presentation/accounts/views.py _is_local).
    warn "no administrator yet: create one with"
    warn "  sudo -u $SVC_USER $APP_DIR/.venv/bin/python $APP_DIR/manage.py createsuperuser"
    warn "  (or run this script again without --yes)"
  else
    admin="${PRE_ADMIN_USER:-$(ask "Administrator username" "admin")}"; pass="${PRE_ADMIN_PASS:-$(ask_secret "Administrator password (12+ characters)")}"
    DJANGO_SUPERUSER_USERNAME="$admin" DJANGO_SUPERUSER_PASSWORD="$pass" DJANGO_SUPERUSER_EMAIL="$admin@localhost" \
      as_app --preserve-env=DJANGO_SUPERUSER_USERNAME,DJANGO_SUPERUSER_PASSWORD,DJANGO_SUPERUSER_EMAIL \
      "$APP_DIR/.venv/bin/python" "$APP_DIR/manage.py" createsuperuser --noinput >/dev/null
    ok "administrator '$admin' created"
  fi
fi

# ---- 5b. FreeRADIUS: install and connect it to its PostgreSQL database (fresh servers) ----------------------
RAD_DIR=/etc/freeradius/3.0
WANT_RADIUS=0
RADIUS_INIT_DONE=0
if command -v freeradius >/dev/null 2>&1; then WANT_RADIUS=1
elif [ "$MODE" = install ]; then
  if [ -n "$PRE_WANT_RADIUS" ]; then [ "$PRE_WANT_RADIUS" = y ] && WANT_RADIUS=1
  elif [ "$(ask "Install FreeRADIUS (RADIUS / AAA logins for your network devices) too? (y/n)" "y")" = y ]; then WANT_RADIUS=1; fi
fi
if [ "$WANT_RADIUS" = 1 ]; then
  step "FreeRADIUS"
  need=(); for p in freeradius freeradius-postgresql freeradius-utils postgresql-client; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
  if [ ${#need[@]} -gt 0 ]; then
    apt_install "${need[@]}" || die "Could not install ${need[*]}"
    ok "installed: ${need[*]}"
  fi
  [ -d "$RAD_DIR" ] || die "FreeRADIUS configuration folder $RAD_DIR not found"
  RAD_BACKUP="$BACKUP_ROOT/freeradius-config-$STAMP.tar.gz"
  tar -czf "$RAD_BACKUP" -C /etc freeradius && ok "FreeRADIUS configuration saved: $RAD_BACKUP"
  rad_restore() { rm -rf /etc/freeradius && tar -xzf "$RAD_BACKUP" -C /etc; warn "FreeRADIUS configuration restored"; }

  RPASS="$(env_get RADIUS_DB_PASSWORD)"
  if [ -z "$RPASS" ] || [ "$RPASS" = "change-me" ]; then
    # new RADIUS database + user and the FreeRADIUS tables (the sql module is written by setup_sql.sh below)
    RDB="$(env_get RADIUS_DB_NAME)"; RDB="${RDB:-radius}"; RUSER="$(env_get RADIUS_DB_USER)"; RUSER="${RUSER:-radius}"
    RPASS="$(head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
    pg_ensure_server
    pg_create "$RDB" "$RUSER" "$RPASS" || die "Could not create the RADIUS database as the postgres superuser (run: sudo -u postgres psql)."
    if [ "$(runuser -u postgres -- psql -X -tA -d "$RDB" -c "SELECT to_regclass('public.radcheck') IS NULL")" = t ]; then
      # created as the radius role, so FreeRADIUS and the app own the tables they write
      { echo 'SET ROLE :"role";'; cat "$RAD_DIR/mods-config/sql/main/postgresql/schema.sql"; } \
        | runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -v role="$RUSER" -d "$RDB" >/dev/null \
        || die "Could not load the FreeRADIUS tables"
      ok "FreeRADIUS tables created in database '$RDB'"
    fi
    env_set RADIUS_DB_NAME "$RDB"; env_set RADIUS_DB_USER "$RUSER"; env_set RADIUS_DB_PASSWORD "$RPASS"
    env_set RADIUS_DB_HOST 127.0.0.1; env_set RADIUS_DB_PORT 5432
    ok "RADIUS database ready (password generated and stored in .env)"
  else ok "existing RADIUS database settings kept"; fi

  # Always point FreeRADIUS at its database, even when the password already existed (writes the sql
  # module from .env and enables it, replacing the packaged settings). install.sh restarts FreeRADIUS
  # below, so skip the restart inside the helper.
  SETUP_SQL_NO_RESTART=1 APP_DIR="$APP_DIR" ENV_FILE="$APP_DIR/.env" RAD_DIR="$RAD_DIR" \
    bash "$APP_DIR/deploy/radius/setup_sql.sh" \
    && ok "FreeRADIUS sql module configured from .env" \
    || warn "could not configure the FreeRADIUS sql module; run: sudo bash $APP_DIR/deploy/radius/setup_sql.sh"

  # Make .env readable by $SVC_USER before running radius_init (env_set above may reset ownership to root),
  # and never infer wildcard access for accounts with missing grants during an update.
  chown "root:$SVC_USER" "$APP_DIR/.env"; chmod 640 "$APP_DIR/.env"
  if py radius_init >/dev/null; then
    RADIUS_INIT_DONE=1
    ok "RADIUS tables and device-access markers ready"
  else
    warn "RADIUS initialization failed. Check connectivity and unassigned users. Existing policy left unchanged."
  fi

  # "where this user may log in" policy (RADIUS / AAA -> AAA Users)
  # written on every install, so an update of the policy reaches a server that already has it (the FreeRADIUS
  # folder is backed up above and restored if the configuration check below fails)
  if [ "$RADIUS_INIT_DONE" = 1 ]; then
    if ! cmp -s "$APP_DIR/deploy/radius/dbms_device_limit" "$RAD_DIR/policy.d/dbms_device_limit"; then
      install -m 640 -o root -g freerad "$APP_DIR/deploy/radius/dbms_device_limit" "$RAD_DIR/policy.d/dbms_device_limit"
    fi
    SITE_DEF="$RAD_DIR/sites-enabled/default"
    if [ -f "$SITE_DEF" ] && ! grep -q "dbms_device_limit" "$SITE_DEF"; then
      awk 'BEGIN{inauth=0;done=0}
           /^authorize[ \t]*\{/{inauth=1}
           {print}
           inauth && !done && /^[ \t]*-?sql[ \t]*$/ {print "\tdbms_device_limit"; done=1}
           inauth && /^\}/{inauth=0}' "$(readlink -f "$SITE_DEF")" > "$WORK/dbms-default"
      if grep -q "dbms_device_limit" "$WORK/dbms-default"; then
        cp "$WORK/dbms-default" "$(readlink -f "$SITE_DEF")"; ok "per-device login limits enabled"
      else warn "no 'sql' line in authorize { } of $SITE_DEF: per-device login limits not enabled"; fi
      rm -f "$WORK/dbms-default"
    fi
  fi
  # Huawei switches limited to privilege 0-3 (NAS Clients type "Huawei (levels 0-3 only)")
  install -m 640 -o root -g freerad "$APP_DIR/deploy/radius/dbms_huawei_levels" "$RAD_DIR/policy.d/dbms_huawei_levels"
  if [ -f "$SITE_DEF" ] && ! grep -q "dbms_huawei_levels" "$SITE_DEF"; then
    awk 'BEGIN{done=0} {print} !done && /^post-auth[ \t]*\{/ {print "\tdbms_huawei_levels"; done=1}' "$(readlink -f "$SITE_DEF")" > "$WORK/dbms-default"
    if grep -q "dbms_huawei_levels" "$WORK/dbms-default"; then cp "$WORK/dbms-default" "$(readlink -f "$SITE_DEF")"; ok "Huawei 0-3 level switches supported"; fi
    rm -f "$WORK/dbms-default"
  fi
  if freeradius -C >/dev/null 2>&1; then
    systemctl enable freeradius >/dev/null 2>&1; systemctl restart freeradius && ok "FreeRADIUS is running"
  else
    rad_restore; systemctl restart freeradius 2>/dev/null || true
    warn "FreeRADIUS rejected the new configuration (check: sudo freeradius -XC); the previous one was restored"
  fi
  # RADIUS ports 1812-1813/udp: opened per NAS Clients device in section 6 (enable_firewall_sync.sh),
  # not for the whole internet
fi

chown "root:$SVC_USER" "$APP_DIR/.env"; chmod 640 "$APP_DIR/.env"

# ---- 6. RADIUS (only when it is configured) ------------------------------------------------------------
RADIUS_FIREWALL_READY=0
FIREWALL_FAILED=0
if [ -n "$(env_get RADIUS_DB_PASSWORD)" ] && [ "$(env_get RADIUS_DB_PASSWORD)" != "change-me" ]; then
  step "RADIUS / AAA"
  if [ "$RADIUS_INIT_DONE" != 1 ]; then
    if py radius_init >/dev/null; then ok "RADIUS tables ready"; else warn "RADIUS initialization incomplete. Review the error and existing access assignments."; fi
  fi
  if command -v freeradius >/dev/null 2>&1 || command -v radiusd >/dev/null 2>&1; then
    # radpostauth columns (nasipaddress, nasidentifier, calledstationid, callingstationid = source IP) + the post-auth query
    if ENV_FILE="$APP_DIR/.env" bash "$APP_DIR/deploy/radius/enable_login_log.sh" >"$WORK/dbms-login-log" 2>&1; then ok "logins are recorded with their device and source IP"
    else
      warn "device logging for logins could not be enabled; the reason:"
      { grep -q "ERROR" "$WORK/dbms-login-log" && sed -n '/ERROR/,$p' "$WORK/dbms-login-log" || tail -n 8 "$WORK/dbms-login-log"; } | sed 's/^/      /' >&2
      warn "fix it, then run: sudo bash $APP_DIR/deploy/radius/enable_login_log.sh"
    fi
    rm -f "$WORK/dbms-login-log"
    if [ "$(env_get RADIUS_DYNAMIC_CLIENTS)" = 1 ] && grep -qs "dbms_dynamic_clients" /etc/freeradius/3.0/clients.conf; then ok "new single IPv4 switches work at once (no FreeRADIUS restart)"
    elif ENV_FILE="$APP_DIR/.env" bash "$APP_DIR/deploy/radius/enable_dynamic_clients.sh" >/dev/null 2>&1; then ok "new single IPv4 switches work at once (no FreeRADIUS restart)"
    else warn "could not enable instant switch adding; run: sudo bash $APP_DIR/deploy/radius/enable_dynamic_clients.sh"; fi
    # BlastRADIUS (CVE-2024-3596): Message-Authenticator required once a device sends it ("auto")
    rc=0
    RAD_DIR="$RAD_DIR" bash "$APP_DIR/deploy/radius/enable_blastradius.sh" >"$WORK/dbms-blast" 2>&1 || rc=$?
    case "$rc" in
      0) ok "BlastRADIUS protection on (Message-Authenticator)";;
      2) warn "BlastRADIUS protection needs a newer FreeRADIUS:"; sed 's/^/      /' "$WORK/dbms-blast" >&2;;
      *) warn "BlastRADIUS protection not enabled; the reason:"; tail -n 4 "$WORK/dbms-blast" | sed 's/^/      /' >&2
         warn "fix it, then run: sudo bash $APP_DIR/deploy/radius/enable_blastradius.sh";;
    esac
    rm -f "$WORK/dbms-blast"
    if [ ! -f /etc/sudoers.d/vault-radius ]; then
      sed "s/^dbms /$SVC_USER /" "$APP_DIR/deploy/radius/sudoers-dbms.example" > "$WORK/dbms-radius"
      if visudo -cf "$WORK/dbms-radius" >/dev/null; then install -m 440 "$WORK/dbms-radius" /etc/sudoers.d/vault-radius; ok "the app may restart FreeRADIUS after NAS changes"; fi
      rm -f "$WORK/dbms-radius"
    fi
    # On a fresh server UFW is normally inactive until section 8b. Install the helper now,
    # but never try to reconcile rules against an inactive firewall.
    if SETUP_FIREWALL_NO_SYNC=1 APP_DIR="$APP_DIR" ENV_FILE="$APP_DIR/.env" SVC_USER="$SVC_USER" \
      bash "$APP_DIR/deploy/radius/enable_firewall_sync.sh"; then
      RADIUS_FIREWALL_READY=1
      if [ "$(ufw_state)" = active ]; then
        UFW_EXPECT_ACTIVE=1
        if sync_managed_radius_firewall; then ok "managed RADIUS firewall rules synchronized"
        else warn "RADIUS firewall sync not confirmed; will retry at final verification"; fi
      fi
    else
      FIREWALL_FAILED=1
      warn "could not install RADIUS firewall sync helper; check the reason above"
    fi
  fi
fi

# ---- 7. service ------------------------------------------------------------------------------------
step "Service"
PORT=8495
for unit in /etc/systemd/system/vault.service /etc/systemd/system/dbms.service; do
  [ -f "$unit" ] || continue
  p="$(grep -oE -- '--port[ =]+[0-9]+' "$unit" | grep -oE '[0-9]+' | head -n1 || true)"; PORT="${p:-$PORT}"; break
done
sed -e "s|^User=.*|User=$SVC_USER|" -e "s|^Group=.*|Group=$SVC_USER|" -e "s|^WorkingDirectory=.*|WorkingDirectory=$APP_DIR|" \
    -e "s|^ExecStart=.*|ExecStart=$APP_DIR/.venv/bin/python manage.py serve --host 127.0.0.1 --port $PORT|" \
    "$APP_DIR/deploy/systemd/vault.service" > /etc/systemd/system/vault.service
systemctl daemon-reload
systemctl enable vault >/dev/null 2>&1 || warn "could not enable the vault service"
ok "service 'vault' uses port $PORT"

# ---- 8a. fresh server: HTTPS website with nginx and a self-signed certificate ---------------------------
proxied_site() { grep -RlE "proxy_pass[[:space:]]+https?://(127\.0\.0\.1|localhost):$PORT" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null | head -n1 || true; }
WANT_HTTPS=0
if [ "$TRUSTED_HTTPS" = 1 ]; then
  # No self-signed bootstrap or fallback: the trusted helper provisions ACME after the app starts.
  need=(); for p in nginx openssl; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
  if [ ${#need[@]} -gt 0 ]; then apt_install "${need[@]}" || die "Could not install ${need[*]}"; fi
elif [ "$HTTPS_MODE" != off ] && [ -z "$(proxied_site)" ] && [ "$MODE" = update ] && [ -f /etc/ssl/dbms/dbms.crt ]; then
  WANT_HTTPS=1          # HTTPS was chosen before but the site never came up: finish it now
elif [ -z "$(proxied_site)" ] && [ "$MODE" = install ] && [ "$PRE_WANT_HTTPS" = y ]; then
  WANT_HTTPS=1
fi
if [ "$WANT_HTTPS" = 1 ]; then
  step "HTTPS website"
  need=(); for p in nginx openssl; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
  if [ ${#need[@]} -gt 0 ]; then
    apt_install "${need[@]}" || die "Could not install ${need[*]}"
    ok "installed: ${need[*]}"
  fi
  ADDR="$(env_get DJANGO_ALLOWED_HOSTS | tr ',' '\n' | grep -vE '^(localhost|127\.0\.0\.1|::1)?$' | tail -n1 || true)"
  ADDR="${ADDR:-$(hostname -I | awk '{print $1}')}"
  ADDR="$(browser_address "$ADDR")" || die "Unsafe or invalid nginx address; site left unchanged."
  mkdir -p /etc/ssl/dbms; chmod 700 /etc/ssl/dbms
  if [ ! -f /etc/ssl/dbms/dbms.crt ]; then
    cert_addr="${ADDR#[}"; cert_addr="${cert_addr%]}"
    if [[ "$cert_addr" =~ ^[0-9.]+$ ]] || [[ "$cert_addr" == *:* ]]; then SAN="IP:$cert_addr"; else SAN="DNS:$cert_addr"; fi
    openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=$cert_addr" -addext "subjectAltName=$SAN" \
      -keyout /etc/ssl/dbms/dbms.key -out /etc/ssl/dbms/dbms.crt >/dev/null 2>&1 || die "Could not create the certificate"
    chmod 600 /etc/ssl/dbms/dbms.key; ok "certificate created for $ADDR (valid 10 years; replace it with a real one any time)"
  fi
  sed -e "s|backup.example.com|$ADDR|g" -e "s|/etc/ssl/certs/dbms.crt|/etc/ssl/dbms/dbms.crt|" \
      -e "s|/etc/ssl/private/dbms.key|/etc/ssl/dbms/dbms.key|" -e "s|127.0.0.1:8495|127.0.0.1:$PORT|" \
      "$APP_DIR/deploy/nginx/nginx-dbms.conf" > /etc/nginx/sites-available/dbms
  if [[ "$ADDR" == *:* ]]; then
    sed -i -e '/^    listen 80;/a\    listen [::]:80;' -e '/^    listen 443 ssl;/a\    listen [::]:443 ssl;' /etc/nginx/sites-available/dbms
  fi
  # a rate-limit zone declared twice makes nginx reject everything: harden.sh may already declare
  # vault_login in conf.d, so leave out every zone that already exists
  for zone in vault_login vault_api; do
    if grep -RqsE "^[[:space:]]*limit_req_zone[^;]*zone=$zone:" /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled --exclude=dbms 2>/dev/null; then
      sed -i "/^limit_req_zone[^;]*zone=$zone:/d" /etc/nginx/sites-available/dbms
    fi
  done
  ln -sf /etc/nginx/sites-available/dbms /etc/nginx/sites-enabled/dbms
  rm -f /etc/nginx/sites-enabled/default
  if nginx -t >/dev/null 2>&1; then systemctl enable nginx >/dev/null 2>&1; systemctl reload nginx 2>/dev/null || systemctl restart nginx; ok "website published on https://$ADDR"
  else
    warn "nginx rejected the site; nginx says:"
    nginx -t 2>&1 | grep -vE "syntax is ok|test is successful" | tail -n 6 | sed 's/^/      /' >&2
    rm -f /etc/nginx/sites-enabled/dbms
    warn "fix it, then: sudo ln -sf /etc/nginx/sites-available/dbms /etc/nginx/sites-enabled/dbms && sudo nginx -t && sudo systemctl reload nginx"
  fi
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow 80/tcp >/dev/null; ufw allow 443/tcp >/dev/null; ok "firewall: 80/tcp and 443/tcp open"
  fi
fi

# ---- 8. nginx in front: pass the real visitor IP, hide the version ------------------------------------
if command -v nginx >/dev/null 2>&1; then
  step "nginx"
  SITE="$(grep -RlE "proxy_pass[[:space:]]+https?://(127\.0\.0\.1|localhost):$PORT" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null | head -n1 || true)"
  if [ -n "$SITE" ]; then
    SITE="$(readlink -f "$SITE")"
    if ! grep -q "X-Forwarded-For" "$SITE" || ! grep -q "X-Forwarded-Proto" "$SITE" || ! grep -q "X-Forwarded-Host" "$SITE" || ! grep -q "server_tokens off" "$SITE"; then
      cp -p "$SITE" "$BACKUP_ROOT/nginx-$(basename "$SITE")-$STAMP"
      # add each header ONLY if that exact header is missing: a header sent twice ("https, https")
      # is rejected by the app with "Header X-Forwarded-Proto malformed"
      for hv in "X-Forwarded-Host \$host" "X-Forwarded-Proto \$scheme" "X-Forwarded-For \$remote_addr"; do
        grep -q "proxy_set_header[[:space:]]\+${hv%% *}[[:space:]]" "$SITE" || \
          sed -i -E "/proxy_pass[[:space:]]+https?:\/\/(127\.0\.0\.1|localhost):$PORT/a\\        proxy_set_header $hv;" "$SITE"
      done
      grep -q "server_tokens off" "$SITE" || sed -i -E "/proxy_pass[[:space:]]+https?:\/\/(127\.0\.0\.1|localhost):$PORT/a\\        server_tokens off;" "$SITE"
      if nginx -t >/dev/null 2>&1; then systemctl reload nginx; ok "nginx now passes the real visitor IP ($SITE)"
      else cp -p "$BACKUP_ROOT/nginx-$(basename "$SITE")-$STAMP" "$SITE"; warn "nginx rejected the change; original restored ($SITE)"; fi
    else ok "nginx already passes the real visitor IP"; fi
    [ "$(env_get DBMS_BEHIND_PROXY)" = 1 ] || { env_set DBMS_BEHIND_PROXY 1; ok "app trusts nginx for the visitor IP"; }
    # HTTP/2: the page's CSS and scripts arrive in parallel over one HTTPS connection (faster first visit)
    if grep -qE "^[[:space:]]*listen[[:space:]]+[^;]*443[^;]*ssl" "$SITE" && ! grep -qE "http2" "$SITE"; then
      cp -p "$SITE" "$BACKUP_ROOT/nginx-h2-$(basename "$SITE")-$STAMP"
      sed -i -E "s/^([[:space:]]*listen[[:space:]]+[^;]*443[^;]*ssl)([^;]*);/\1 http2\2;/" "$SITE"
      if nginx -t >/dev/null 2>&1; then systemctl reload nginx; ok "nginx: HTTP/2 on"
      else cp -p "$BACKUP_ROOT/nginx-h2-$(basename "$SITE")-$STAMP" "$SITE"; warn "nginx refused HTTP/2; left as it was"; fi
    fi
    # API rate limit of older installs: 2 requests a second refused a page refresh ("Too many requests")
    # grep -R follows symlinks: resolve each to the real file, once, so sed edits it and leaves the
    # sites-enabled symlink a symlink (sed -i on a symlink replaces it with a copy)
    mapfile -d '' -t OLDRATE < <(grep -RlzE --exclude="*.vault-bak-*" "zone=vault_api(:10m rate=120r/m| burst=40 )" /etc/nginx 2>/dev/null \
               | while IFS= read -r -d '' f; do readlink -fz -- "$f"; done | sort -zu)
    if [ "${#OLDRATE[@]}" -gt 0 ]; then
      # Number the per-run backups to avoid collisions when paths encode to the same filename.
      RATE_BACKUP="$(mktemp -d "$BACKUP_ROOT/nginx-rate-$STAMP.XXXXXX")"
      for i in "${!OLDRATE[@]}"; do cp -p -- "${OLDRATE[i]}" "$RATE_BACKUP/$i"; done
      if sed -i -E "s/zone=vault_api:10m rate=120r\/m/zone=vault_api:10m rate=600r\/m/; s/zone=vault_api burst=40 /zone=vault_api burst=120 /" -- "${OLDRATE[@]}" && nginx -t >/dev/null 2>&1 && systemctl reload nginx; then
        ok "nginx: API limit 10 requests a second (burst 120)"
      else
        restored=1
        for i in "${!OLDRATE[@]}"; do
          cp -p -- "$RATE_BACKUP/$i" "${OLDRATE[i]}" || restored=0
        done
        [ "$restored" = 1 ] || die "Restoring nginx API rate files failed; use backups in $RATE_BACKUP."
        if nginx -t >/dev/null 2>&1 && systemctl reload nginx; then
          warn "nginx refused the new API limit; original configuration restored and reloaded"
        else
          die "Validating or reloading the restored nginx configuration failed; inspect nginx and backups in $RATE_BACKUP."
        fi
      fi
    fi
    if grep -qE "listen[[:space:]]+[^;]*443" "$SITE"; then
      for k in DBMS_SECURE_COOKIES DBMS_FORCE_HTTPS; do [ "$(env_get $k)" = 1 ] || { env_set $k 1; ok "$k=1 (site uses HTTPS)"; }; done
    fi
  else warn "no nginx site proxies to port $PORT yet: see deploy/nginx/nginx-dbms.conf"; fi
fi

# ---- 8b. optional: turn on the ufw firewall (SSH, web and RADIUS stay open) ---------------------------
DO_UFW=0
UFW_STATE="$(ufw_state)"
if [ "$UFW_STATE" = active ]; then UFW_EXPECT_ACTIVE=1; fi
case "$UFW_STATE" in
  inactive|unavailable)
    if [ "$MODE" = install ]; then
      if [ -n "$PRE_WANT_UFW" ]; then [ "$PRE_WANT_UFW" = y ] && DO_UFW=1
      elif [ "$(ask "Turn on the ufw firewall now (SSH, web and RADIUS stay open, the rest is blocked)? (y/n)" "y")" = y ]; then DO_UFW=1; fi
    fi;;
  unknown)
    FIREWALL_FAILED=1
    warn "could not determine ufw status; firewall left unchanged";;
esac
if [ "$DO_UFW" = 1 ]; then
  UFW_EXPECT_ACTIVE=1
  step "Firewall (ufw)"
  if [ "$UFW_STATE" = unavailable ]; then
    apt_install ufw || die "Could not install the selected ufw firewall"
    ok "installed: ufw"
  fi
  # Recheck, including after package installation. Never activate an unknown firewall state.
  case "$(ufw_state)" in
    inactive)
      # allow SSH FIRST so enabling the firewall does not lock the admin out (standard OpenSSH port)
      ufw allow OpenSSH >/dev/null 2>&1 || ufw allow 22/tcp >/dev/null || die "Could not prepare SSH access. Firewall left inactive."
      if command -v nginx >/dev/null 2>&1; then
        ufw allow 80/tcp >/dev/null && ufw allow 443/tcp >/dev/null || die "Could not prepare web access. Firewall left inactive."
      fi
      if ufw --force enable >/dev/null 2>&1 && [ "$(ufw_state)" = active ]; then
        ok "firewall enabled"
      else
        FIREWALL_FAILED=1
        warn "could not confirm ufw activation. Check its status and SSH access before using the firewall."
      fi;;
    active) ok "firewall already enabled";;
    *)
      FIREWALL_FAILED=1
      warn "could not determine active/inactive ufw status; firewall left unchanged";;
  esac
  if [ "$FIREWALL_FAILED" = 0 ] && [ "$RADIUS_FIREWALL_READY" = 1 ]; then
    if sync_managed_radius_firewall; then
      ok "managed RADIUS firewall rules synchronized"
    else
      warn "RADIUS firewall sync not confirmed; will retry at final verification"
    fi
  fi
fi

# ---- 8c. hardening: login rate limit, fail2ban, automatic security updates -----------
step "Hardening"
if ! APP_DIR="$APP_DIR" ENV_FILE="$APP_DIR/.env" bash "$APP_DIR/deploy/maintenance/harden.sh" 2>&1 | sed 's/^/  /'; then
  warn "hardening finished with warnings (above); fix them, then run: sudo bash $APP_DIR/deploy/maintenance/harden.sh"
fi

# ---- 9. start and check ------------------------------------------------------------------------------
step "Start"
systemctl restart vault
for _ in $(seq 1 20); do curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1 && break; sleep 1; done
if curl -fsS "http://127.0.0.1:$PORT/healthz" >/dev/null 2>&1; then ok "the website is answering"
else rollback; die "The new version did not start (see: journalctl -u vault -n 50). The previous version was restored."; fi

# ---- 9b. Session Log: syslog receiver (who ran which command on the devices) ----------------------------
if APP_DIR="$APP_DIR" ENV_FILE="$APP_DIR/.env" SVC_USER="$SVC_USER" bash "$APP_DIR/deploy/maintenance/enable_syslog.sh" >"$WORK/vault-syslog" 2>&1; then
  ok "Session Log: configured listeners verified"
  grep -F 'syslog receiver verified:' "$WORK/vault-syslog" | sed 's/^/      /' || true
else
  warn "the syslog receiver for Session Log could not start; the reason:"
  { grep -q "ERROR" "$WORK/vault-syslog" && sed -n '/ERROR/,$p' "$WORK/vault-syslog" || tail -n 8 "$WORK/vault-syslog"; } | sed 's/^/      /' >&2
  warn "fix it, then run: sudo bash $APP_DIR/deploy/maintenance/enable_syslog.sh   (the rest of VAULT works without it)"
fi
rm -f "$WORK/vault-syslog"

if [ "$TRUSTED_HTTPS" = 1 ]; then
  step "Trusted HTTPS ($HTTPS_ADDRESS)"
  python3 -I -B "$APP_DIR/deploy/lib/trusted_https.py" "${HTTPS_MODE#trusted-}" "$HTTPS_ADDRESS" \
    --email "$HTTPS_EMAIL" --agree-tos --app-dir "$APP_DIR" --port "$PORT" \
    || die "Trusted HTTPS setup failed. The existing application/certificate configuration was retained when rollback succeeded; no self-signed fallback. Correct the reported issue and retry."
fi

# The syslog service is installed by now, so reconciliation covers BOTH RADIUS and syslog.
# An intentionally inactive/unavailable UFW is reported explicitly, not treated as enforced.
# A configured active firewall that still cannot be reconciled is a failed final verification.
if [ "$RADIUS_FIREWALL_READY" = 1 ] || [ "$UFW_EXPECT_ACTIVE" = 1 ]; then
  step "Final managed firewall verification"
  case "$(ufw_state)" in
    unavailable)
      warn "ufw is not installed; managed RADIUS / syslog firewall rules are not enforced"
      if [ "$UFW_EXPECT_ACTIVE" = 1 ]; then FIREWALL_FAILED=1; fi;;
    inactive)
      warn "ufw is inactive; managed RADIUS / syslog firewall rules are not enforced"
      if [ "$UFW_EXPECT_ACTIVE" = 1 ]; then FIREWALL_FAILED=1; fi;;
    active)
      if [ "$RADIUS_FIREWALL_READY" = 1 ]; then
        if sync_managed_radius_firewall; then
          ok "final managed firewall reconciliation succeeded"
        else
          FIREWALL_FAILED=1
          warn "RADIUS firewall sync not confirmed. Check ufw and the NAS list before relying on these rules."
        fi
      else ok "ufw remains active"; fi;;
    unknown)
      FIREWALL_FAILED=1
      warn "could not determine ufw status. Managed firewall rules are not verified.";;
  esac
fi

# Check the final .env after nginx and domain setup, in the service's working directory.
# Fresh installs still need site-specific management networks, so warnings are advisory by default.
step "Django deployment security checks"
DEPLOY_FAIL_LEVEL=ERROR
if [ "${VAULT_STRICT_DEPLOY:-0}" = 1 ]; then DEPLOY_FAIL_LEVEL=WARNING; fi
if ! (cd "$APP_DIR" && py check --deploy --fail-level "$DEPLOY_FAIL_LEVEL"); then
  die "Django deployment verification failed. The installation remains in place. Review the checks above before using the site."
fi

if [ "$FIREWALL_FAILED" = 1 ]; then
  die "Firewall setup or final reconciliation failed. The installed services remain in place. Review the firewall warnings above and rerun the installer after correcting them."
fi

printf "\n${c_g}Done.${c_0} %s finished. Open the website and press Ctrl+F5.\n" "$([ $MODE = install ] && echo Installation || echo Update)"
[ -n "$CODE_BACKUP" ] && echo "Previous version kept in: $CODE_BACKUP"
echo "Log of this run: $LOG"
