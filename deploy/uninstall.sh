#!/usr/bin/env bash
# Completely remove VAULT from this server: the app, its service, the nginx site, the two databases and the
# FreeRADIUS configuration VAULT added. Use it to decommission a server, or to start a clean install again.
#
#   sudo bash /opt/vault/deploy/uninstall.sh          # asks you to confirm
#   sudo bash /opt/vault/deploy/uninstall.sh --yes    # no prompt
#
# WARNING: this DELETES the databases (backups, users, RADIUS data) and the encryption key. It cannot be
# undone. Only run it when you do not need any of that data.
set -u
APP_DIR="${APP_DIR:-/opt/vault}"; SVC_USER="${SVC_USER:-vault}"
RAD_DIR=/etc/freeradius/3.0
YES=0; [ "${1:-}" = "--yes" ] && YES=1
c_r='\033[1;31m'; c_g='\033[1;32m'; c_0='\033[0m'
ok(){ printf "${c_g} OK${c_0} %s\n" "$*"; }

[ "$(id -u)" -eq 0 ] || { echo "Run with sudo:  sudo bash $0"; exit 1; }

envv(){ [ -f "$APP_DIR/.env" ] || return 0; { grep -E "^$1=" "$APP_DIR/.env" || true; } | tail -n1 | cut -d= -f2- | tr -d '\r' | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e "s/^[\"'](.*)[\"']\$/\1/"; }
DBN="$(envv DBMS_DB_NAME)";   DBN="${DBN:-dbms}";   DBU="$(envv DBMS_DB_USER)";   DBU="${DBU:-dbms}"
RDB="$(envv RADIUS_DB_NAME)"; RDB="${RDB:-radius}"; RUSER="$(envv RADIUS_DB_USER)"; RUSER="${RUSER:-radius}"

if [ "$YES" != 1 ]; then
  printf "${c_r}This permanently DELETES:${c_0}\n"
  printf "  - %s  (app, .env, data, backups, encryption key)\n" "$APP_DIR"
  printf "  - databases '%s' and '%s' (and their PostgreSQL roles)\n" "$DBN" "$RDB"
  printf "  - the vault services, the nginx site, and VAULT's FreeRADIUS config\n"
  read -r -p "Type REMOVE to continue: " a
  [ "$a" = "REMOVE" ] || { echo "cancelled."; exit 0; }
fi

for s in vault vault-syslog dbms; do systemctl stop "$s" 2>/dev/null; systemctl disable "$s" 2>/dev/null; done
rm -f /etc/systemd/system/vault.service /etc/systemd/system/vault-syslog.service /etc/systemd/system/dbms.service; systemctl daemon-reload 2>/dev/null; ok "service removed"

runuser -u postgres -- psql -X -q -v ON_ERROR_STOP=1 -v d1="$DBN" -v d2="$RDB" -v u1="$DBU" -v u2="$RUSER" <<'SQL' 2>/dev/null \
  && ok "databases '$DBN' and '$RDB' dropped" || echo "  ! could not drop databases (try: sudo -u postgres psql)"
SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE)', :'d1') \gexec
SELECT format('DROP DATABASE IF EXISTS %I WITH (FORCE)', :'d2') \gexec
SELECT format('DROP ROLE IF EXISTS %I', :'u1') \gexec
SELECT format('DROP ROLE IF EXISTS %I', :'u2') \gexec
SQL
rm -rf /etc/vault

rm -f /etc/nginx/sites-enabled/dbms /etc/nginx/sites-available/dbms /etc/nginx/conf.d/vault-ratelimit.conf; rm -rf /etc/ssl/dbms
# Remove only trusted HTTPS sites and renewal units carrying the VAULT marker.
# Preserve Certbot certificate lineages/private keys: they may be used by other sites.
for site in /etc/nginx/sites-available/vault-ip-* /etc/nginx/sites-available/vault-domain-*; do
  [ -f "$site" ] && [ ! -L "$site" ] && grep -qx '# VAULT managed trusted HTTPS' "$site" || continue
  enabled="/etc/nginx/sites-enabled/$(basename "$site")"
  if [ -L "$enabled" ] && [ "$(readlink -f "$enabled")" = "$site" ]; then rm -f "$enabled"; fi
  rm -f "$site"
done
for timer in /etc/systemd/system/vault-ip-*-renew.timer /etc/systemd/system/vault-domain-*-renew.timer; do
  [ -f "$timer" ] && [ ! -L "$timer" ] && grep -qx '# VAULT managed trusted HTTPS' "$timer" || continue
  unit="$(basename "$timer" .timer)"
  systemctl disable --now "$unit.timer" 2>/dev/null || printf "Warning: could not disable %s.timer\n" "$unit" >&2
  for file in "$timer" "/etc/systemd/system/$unit.service" "/etc/letsencrypt/renewal-hooks/deploy/${unit%-renew}-reload"; do
    if [ -f "$file" ] && [ ! -L "$file" ] && grep -qx '# VAULT managed trusted HTTPS' "$file"; then rm -f "$file"; fi
  done
done
systemctl daemon-reload 2>/dev/null || true
if command -v nginx >/dev/null 2>&1; then
  if nginx -t >/dev/null 2>&1; then systemctl reload nginx 2>/dev/null || true
  else printf "Warning: nginx configuration did not validate; not reloading it.\n" >&2; fi
fi
ok "nginx site removed (Certbot certificate lineages retained for manual review)"

# FreeRADIUS: remove the parts VAULT added (FreeRADIUS itself stays installed)
rm -f "$RAD_DIR/mods-enabled/sql"
rm -f "$RAD_DIR/policy.d/dbms_device_limit" "$RAD_DIR/policy.d/dbms_huawei_levels"
rm -f "$RAD_DIR/sites-enabled/dbms_dynamic_clients" "$RAD_DIR/sites-available/dbms_dynamic_clients"
if [ -e "$RAD_DIR/sites-enabled/default" ]; then
  RAD_DEFAULT="$(readlink -f "$RAD_DIR/sites-enabled/default")"
  sed -i -E '/^[[:space:]]*(dbms_device_limit|dbms_huawei_levels)[[:space:]]*$/d' "$RAD_DEFAULT"
fi
if [ -f "$RAD_DIR/clients.conf" ]; then
  sed -i '/^[[:space:]]*client[[:space:]]\+dbms_dynamic[[:space:]]*{/,/^[[:space:]]*}/d' "$RAD_DIR/clients.conf"
fi
rm -f /etc/sudoers.d/vault-radius /etc/sudoers.d/vault-firewall /etc/sudoers.d/dbms-radius /etc/sudoers.d/dbms-firewall /usr/local/sbin/vault-radius-firewall /usr/local/sbin/dbms-radius-firewall
rm -f /etc/fail2ban/jail.d/vault.local /etc/fail2ban/filter.d/vault-login-limit.conf
systemctl reload fail2ban 2>/dev/null || true
rm -rf /etc/vault /etc/dbms
if command -v freeradius >/dev/null 2>&1 && freeradius -C >/dev/null 2>&1; then
  systemctl restart freeradius 2>/dev/null || true
  ok "VAULT's FreeRADIUS config removed"
else
  echo "  ! FreeRADIUS config check failed after cleanup; inspect $RAD_DIR before restarting freeradius" >&2
fi

APP_REAL="$(realpath -m "$APP_DIR")"
if [ -n "$APP_REAL" ] && [ "$APP_REAL" != "/" ] && [ "$APP_REAL" != "/opt" ]; then
  rm -rf "$APP_REAL"
else
  echo "  ! refusing to delete unsafe APP_DIR='$APP_DIR'" >&2
fi
rm -rf /opt/dbms; userdel "$SVC_USER" 2>/dev/null || true; [ "$SVC_USER" != dbms ] && userdel dbms 2>/dev/null || true; ok "application files and service user removed"

printf "\n${c_g}Done.${c_0} VAULT is removed. For a clean install again:\n"
printf "  unzip -o ~/BdREN-VAULT.zip -d /tmp && sudo bash /tmp/vault/deploy/install.sh\n"
