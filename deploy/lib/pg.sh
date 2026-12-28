# Shared PostgreSQL client helpers for the VAULT deploy scripts (sourced, not run).
#
#   . "$(dirname "$0")/../lib/pg.sh"
#   pg_login RADIUS "$ENV_FILE"        # reads RADIUS_DB_* from .env; PG_DB/PG_USER/... = this login
#   pg_sql "SELECT 1"                  # query in the LAST database logged in to
#   pg_sql_in DBMS "SELECT 1"          # query in a database logged in to earlier (pg_login DBMS ...)
#   pg_dump_db out.sql.gz              # pg_dump of the last database, gzip-compressed
#
# Output: no header, one row per line, columns separated by a TAB.
# Passwords go into one mode-600 temporary PGPASSFILE (removed on exit), never on the command line.

pg_envv() {   # pg_envv FILE KEY: value of KEY in FILE (read as text, never executed)
  { grep -E "^$2=" "$1" || true; } | tail -n1 | cut -d= -f2- | tr -d '\r' \
    | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e "s/^[\"'](.*)[\"']\$/\1/"
}

pg_cleanup() {
  if [ -n "${_PG_PASSFILE:-}" ]; then rm -f "$_PG_PASSFILE"; fi
}

pg_login() {  # pg_login PREFIX ENV_FILE   (PREFIX = DBMS or RADIUS)
  local prefix="$1" env_file="$2" default_db pass esc
  case "$prefix" in DBMS) default_db=dbms ;; RADIUS) default_db=radius ;; *) echo "pg_login: unknown prefix $prefix" >&2; return 1 ;; esac
  PG_DB="$(pg_envv "$env_file" "${prefix}_DB_NAME")";         PG_DB="${PG_DB:-$default_db}"
  PG_USER="$(pg_envv "$env_file" "${prefix}_DB_USER")";       PG_USER="${PG_USER:-$default_db}"
  PG_HOST="$(pg_envv "$env_file" "${prefix}_DB_HOST")";       PG_HOST="${PG_HOST:-127.0.0.1}"
  PG_PORT="$(pg_envv "$env_file" "${prefix}_DB_PORT")";       PG_PORT="${PG_PORT:-5432}"
  PG_SSLMODE="$(pg_envv "$env_file" "${prefix}_DB_SSLMODE")"; PG_SSLMODE="${PG_SSLMODE:-prefer}"
  pass="$(pg_envv "$env_file" "${prefix}_DB_PASSWORD")"
  [ -n "$pass" ] || { printf '\033[1;31mERROR:\033[0m %s\n' "${prefix}_DB_PASSWORD is empty in $env_file" >&2; return 1; }
  [[ "$PG_DB$PG_USER$PG_HOST$PG_PORT" =~ ^[A-Za-z0-9_.:@-]+$ ]] \
    || { printf '\033[1;31mERROR:\033[0m %s\n' "${prefix}_DB_* in $env_file have unexpected characters" >&2; return 1; }
  if [ -z "${_PG_PASSFILE:-}" ]; then
    _PG_PASSFILE="$(mktemp)"; chmod 600 "$_PG_PASSFILE"
    trap 'pg_cleanup' EXIT
  fi
  esc="${pass//\\/\\\\}"; esc="${esc//:/\\:}"                      # .pgpass escaping
  printf '%s:%s:%s:%s:%s\n' "$PG_HOST" "$PG_PORT" "$PG_DB" "$PG_USER" "$esc" >> "$_PG_PASSFILE"
  export PGPASSFILE="$_PG_PASSFILE" PGCONNECT_TIMEOUT=10
  printf -v "_PG_${prefix}" '%s' "$PG_HOST $PG_PORT $PG_DB $PG_USER $PG_SSLMODE"
}

pg_sql() {    # pg_sql "SQL"   (in the last database logged in to)
  PGSSLMODE="$PG_SSLMODE" psql -X -q -t -A -F $'\t' -v ON_ERROR_STOP=1 \
    -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" -c "$1"
}

pg_sql_in() { # pg_sql_in PREFIX "SQL"
  local v="_PG_$1" h p d u s
  [ -n "${!v:-}" ] || { echo "pg_sql_in: pg_login $1 first" >&2; return 1; }
  read -r h p d u s <<<"${!v}"
  PGSSLMODE="$s" psql -X -q -t -A -F $'\t' -v ON_ERROR_STOP=1 -h "$h" -p "$p" -U "$u" -d "$d" -c "$2"
}

pg_dump_stream() { # gzip-compressed dump of the last database logged in to
  set -o pipefail
  PGSSLMODE="$PG_SSLMODE" pg_dump --no-owner --no-privileges -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DB" | gzip
}

pg_dump_db() {
  pg_dump_stream > "$1"
}
