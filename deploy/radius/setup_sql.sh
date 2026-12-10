#!/usr/bin/env bash
# Point FreeRADIUS at its PostgreSQL database.
#
# It writes the FreeRADIUS "sql" module from the RADIUS_DB_* settings in .env (so the password is filled
# in automatically), enables it, and - unless the caller handles the restart - restarts FreeRADIUS.
#
# Why this file exists: the packaged "sql" module does not match VAULT's database, so FreeRADIUS cannot
# reach it and device logins fail. This writes VAULT's own module (rlm_sql_postgresql, read_clients from
# the "nas" table). Needs the freeradius-postgresql package.
#
# deploy/install.sh runs this automatically. You can also run it on its own at any time:
#     sudo bash /opt/vault/deploy/radius/setup_sql.sh
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/vault}"
ENV_FILE="${ENV_FILE:-$APP_DIR/.env}"
R="${RAD_DIR:-/etc/freeradius/3.0}"
ok()   { printf '\033[1;32m OK\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m  !\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0"
[ -f "$ENV_FILE" ] || die "$ENV_FILE not found"
[ -d "$R" ] || die "FreeRADIUS folder $R not found (is FreeRADIUS installed?)"

# read a value from .env the same way the app does (strip CR, inline comments, surrounding quotes)
envv() { { grep -E "^$1=" "$ENV_FILE" || true; } | tail -n1 | cut -d= -f2- | tr -d '\r' | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e "s/^[\"'](.*)[\"']\$/\1/"; }
RDB="$(envv RADIUS_DB_NAME)";   RDB="${RDB:-radius}"
RUSER="$(envv RADIUS_DB_USER)"; RUSER="${RUSER:-radius}"
RPASS="$(envv RADIUS_DB_PASSWORD)"
RHOST="$(envv RADIUS_DB_HOST)"; RHOST="${RHOST:-localhost}"
RPORT="$(envv RADIUS_DB_PORT)"; RPORT="${RPORT:-5432}"
RSSL="$(envv RADIUS_DB_SSLMODE)"; RSSL="${RSSL:-prefer}"
[ -n "$RPASS" ] && [ "$RPASS" != "change-me" ] || die "RADIUS_DB_PASSWORD is not set in $ENV_FILE"
# the password goes into a libpq connection string inside a FreeRADIUS quoted string
case "$RPASS" in *\"*|*\\*|*\'*|*\$*|*%*|*[[:space:]]*) die "RADIUS_DB_PASSWORD has a quote, backslash, \$, %, or whitespace that the FreeRADIUS config cannot safely hold; change it";; esac
[[ "$RDB$RUSER$RHOST$RPORT" =~ ^[A-Za-z0-9_.:@-]+$ ]] || die "RADIUS_DB_NAME/USER/HOST/PORT in $ENV_FILE have unexpected characters"
case "$RSSL" in disable|allow|prefer|require|verify-ca|verify-full) ;; *) die "RADIUS_DB_SSLMODE must be disable, allow, prefer, require, verify-ca or verify-full";; esac
[ -f "$R/mods-config/sql/main/postgresql/queries.conf" ] || die "FreeRADIUS PostgreSQL support is missing (apt install freeradius-postgresql)"

# FreeRADIUS 3.2 (Ubuntu 24.04, Debian 13) queries.conf reads ${..class.column_name}, ${..class.packet_xlat} and
# ${..class.reply_xlat} from the sql module: without a "class" section the whole configuration is rejected.
# Empty values = the Class attribute is not stored (VAULT's radacct / radpostauth have no class column).
CLASS_BLOCK=""
if grep -q 'class\.\(column_name\|packet_xlat\|reply_xlat\)' "$R/mods-config/sql/main/postgresql/queries.conf"; then
  CLASS_BLOCK='	class {
		column_name = ""
		packet_xlat = ""
		reply_xlat = ""
	}'
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
[ -f "$R/mods-available/sql" ] && cp -p "$R/mods-available/sql" "$R/mods-available/sql.bak-$STAMP"
TMP_SQL="$(mktemp)"
trap 'rm -f "$TMP_SQL"' EXIT
chmod 600 "$TMP_SQL"
cat > "$TMP_SQL" <<CONF
# Written by VAULT deploy/radius/setup_sql.sh ($STAMP)
sql {
	dialect = "postgresql"
	driver = "rlm_sql_postgresql"
	postgresql {
		send_application_name = yes
	}
	# a full libpq connection string: rlm_sql_postgresql uses radius_db as-is when it contains "="
	radius_db = "host=$RHOST port=$RPORT dbname=$RDB user=$RUSER password=$RPASS sslmode=$RSSL"
	acct_table1 = "radacct"
	acct_table2 = "radacct"
	postauth_table = "radpostauth"
	authcheck_table = "radcheck"
	groupcheck_table = "radgroupcheck"
	authreply_table = "radreply"
	groupreply_table = "radgroupreply"
	usergroup_table = "radusergroup"
	delete_stale_sessions = yes
	pool {
		start = \${thread[pool].start_servers}
		min = \${thread[pool].min_spare_servers}
		max = \${thread[pool].max_servers}
		spare = \${thread[pool].max_spare_servers}
		uses = 0
		retry_delay = 30
		lifetime = 0
		idle_timeout = 60
	}
	# NAS clients come from the "nas" table (RADIUS / AAA -> NAS Clients)
	read_clients = yes
	client_table = "nas"
	# "SQL-Group" is a built-in FreeRADIUS attribute; a custom group name makes the packaged queries.conf fail with "Unknown attribute"
	group_attribute = "SQL-Group"
$CLASS_BLOCK
	\$INCLUDE \${modconfdir}/\${.:name}/main/\${dialect}/queries.conf
}
CONF
if getent group freerad >/dev/null 2>&1; then
  install -m 640 -o root -g freerad "$TMP_SQL" "$R/mods-available/sql"
else
  install -m 640 -o root "$TMP_SQL" "$R/mods-available/sql"
fi
rm -f "$TMP_SQL"
ln -sf ../mods-available/sql "$R/mods-enabled/sql"
ok "sql module written for PostgreSQL database '$RDB' as '$RUSER' on $RHOST:$RPORT (sslmode=$RSSL)"

# The caller (install.sh) restarts FreeRADIUS itself; set SETUP_SQL_NO_RESTART=1 to skip it here.
if [ "${SETUP_SQL_NO_RESTART:-0}" = 1 ]; then
  exit 0
fi
CHK=radiusd; command -v freeradius >/dev/null 2>&1 && CHK=freeradius
if "$CHK" -C >/dev/null 2>&1; then
  systemctl restart freeradius 2>/dev/null || systemctl restart radiusd 2>/dev/null || true
  ok "FreeRADIUS restarted and connected to its database"
else
  warn "FreeRADIUS did not accept the configuration. See the details with:  sudo $CHK -XC"
  warn "Common causes: the radius database or its tables are missing, or RADIUS_DB_PASSWORD in .env does not match the PostgreSQL role."
  exit 1
fi
