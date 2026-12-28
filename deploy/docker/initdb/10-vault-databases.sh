#!/usr/bin/env bash
# Runs once, on the first start of the "db" container (docker-compose.yml, development only): creates the VAULT
# application database and the FreeRADIUS database with their own users, then loads the FreeRADIUS tables as the
# RADIUS user (as deploy/install.sh does on a server). Names and passwords come from .env.
set -euo pipefail

psql=(psql -X -q -v ON_ERROR_STOP=1 --username "$POSTGRES_USER")

create() {   # database user password
  "${psql[@]}" --dbname postgres -v db="$1" -v role="$2" -v pass="$3" <<'SQL'
CREATE ROLE :"role" LOGIN PASSWORD :'pass';
CREATE DATABASE :"db" OWNER :"role";
SQL
}

create "$DBMS_DB_NAME" "$DBMS_DB_USER" "$DBMS_DB_PASSWORD"
create "$RADIUS_DB_NAME" "$RADIUS_DB_USER" "$RADIUS_DB_PASSWORD"

{ echo 'SET ROLE :"role";'; cat /radius-schema/schema.sql; } \
  | "${psql[@]}" --dbname "$RADIUS_DB_NAME" -v role="$RADIUS_DB_USER"
echo "VAULT: databases '$DBMS_DB_NAME' and '$RADIUS_DB_NAME' created, FreeRADIUS tables loaded"
