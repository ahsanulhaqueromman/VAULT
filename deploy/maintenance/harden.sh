#!/usr/bin/env bash
# Server hardening for VAULT. Run by install.sh; safe to run again any time:
#     sudo bash /opt/vault/deploy/maintenance/harden.sh
#
#   1. nginx rate limit on /login and /setup: 10 requests a minute per address (burst 5), then 429.
#   2. fail2ban: an address that fails SSH logins 5 times, or keeps hitting the login rate limit,
#      is banned for 1 day.
#   3. unattended-upgrades: Debian/Ubuntu security updates install automatically every day.
#
# Each part checks itself (nginx -t, fail2ban-client -t) and puts the previous files back on failure.
set -uo pipefail

STAMP="$(date +%Y%m%d-%H%M%S)"
c_b='\033[1;34m'; c_g='\033[1;32m'; c_y='\033[1;33m'; c_r='\033[1;31m'; c_0='\033[0m'
say()  { printf "${c_b}==>${c_0} %s\n" "$*"; }
ok()   { printf "${c_g}  ✓${c_0} %s\n" "$*"; }
warn() { printf "${c_y}  !${c_0} %s\n" "$*"; WARNED=1; }
die()  { printf "${c_r}ERROR:${c_0} %s\n" "$*" >&2; exit 1; }
WARNED=0

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0"
APT_UPDATED=0
apt_wait() {
  local waited=0 locks=(/var/lib/dpkg/lock-frontend /var/lib/dpkg/lock /var/lib/apt/lists/lock /var/cache/apt/archives/lock)
  command -v fuser >/dev/null 2>&1 || return 0
  while fuser "${locks[@]}" >/dev/null 2>&1; do
    if [ "$waited" -eq 0 ]; then
      printf "  another package manager (e.g. unattended-upgrades) is running; waiting for it to finish...\n"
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
      if [ "$i" -eq 0 ]; then printf "  waiting for apt lock to clear...\n"; fi
      sleep 5; i=$((i + 1)); continue
    fi
    return 1
  done
}
apt_install() {
  local need=(); for p in "$@"; do dpkg -s "$p" >/dev/null 2>&1 || need+=("$p"); done
  if [ ${#need[@]} -eq 0 ]; then return 0; fi
  apt_update_once || return 1
  apt_wait || return 1
  DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq "${need[@]}" >/dev/null 2>&1
}

# ---- 1. nginx: login rate limit ---------------------------------------------------------------------------
if command -v nginx >/dev/null 2>&1; then
  say "nginx"
  SITE="$(grep -RlE "proxy_pass[[:space:]]+https?://(127\.0\.0\.1|localhost):[0-9]+" /etc/nginx/sites-enabled/ /etc/nginx/conf.d/ 2>/dev/null | head -n1 || true)"
  if [ -z "$SITE" ]; then
    warn "no nginx site proxies to VAULT; nginx part skipped"
  else
    SITE="$(readlink -f "$SITE")"
    PORT="$(grep -oE "proxy_pass[[:space:]]+https?://(127\.0\.0\.1|localhost):[0-9]+" "$SITE" | head -n1 | grep -oE '[0-9]+$')"
    LIMIT=/etc/nginx/conf.d/vault-ratelimit.conf
    # the copies go outside /etc/nginx: nginx reads every file in sites-enabled/, and a copy of the site there
    # declares its rate-limit zones a second time ("limit_req_zone ... is already bound"), so nginx -t fails
    BK=/var/backups/vault/nginx-harden-$STAMP; mkdir -p "$BK"
    bk() { echo "$BK/$(echo "$1" | tr / _)"; }
    for f in "$SITE" "$LIMIT"; do [ -f "$f" ] && cp -p "$f" "$(bk "$f")"; done
    nginx_restore() {
      for f in "$SITE" "$LIMIT"; do
        if [ -f "$(bk "$f")" ]; then cp -p "$(bk "$f")" "$f"; else rm -f "$f"; fi
      done
    }
    # copies an older harden.sh left in sites-enabled/ (nginx reads them too): move them out. Only its own:
    # "<site>.vault-bak-*" and "<site>.new" next to a site; any other *.new there is someone else's file
    for f in /etc/nginx/sites-enabled/*.vault-bak-* "/etc/nginx/sites-enabled/$(basename "$SITE").new"; do
      [ -f "$f" ] && mv -f "$f" "$BK/" && ok "moved $(basename "$f") out of sites-enabled"
    done
    for e in /etc/nginx/sites-enabled/*; do
      case "$e" in *.new|*.vault-bak-*) continue ;; esac
      f="$e.new"
      [ -f "$f" ] && mv -f "$f" "$BK/" && ok "moved $(basename "$f") out of sites-enabled"
    done
    cat > "$LIMIT" <<'EOF'
# Written by deploy/maintenance/harden.sh: VAULT /login and /setup, 10 requests a minute per address (burst 5).
limit_req_zone $binary_remote_addr zone=vault_login:10m rate=10r/m;
limit_req_status 429;
limit_req_log_level warn;
EOF
    # the VAULT site template (deploy/nginx/nginx-dbms.conf) declares the zone itself: declaring it twice
    # makes nginx reject everything ("zone vault_login is already declared")
    if grep -RqsE "^[[:space:]]*limit_req_zone[^;]*zone=vault_login:" /etc/nginx/nginx.conf /etc/nginx/conf.d /etc/nginx/sites-enabled --exclude="vault-ratelimit.conf*" 2>/dev/null; then
      sed -i '/^limit_req_zone/d' "$LIMIT"
    fi
    # rate-limited login pages, placed before the first "location / {"
    if ! grep -q "zone=vault_login" "$SITE"; then
      awk -v port="$PORT" 'BEGIN{done=0}
        !done && /^[ \t]*location[ \t]+\/[ \t]*\{/ {
          print "    # vault-hardening: slow down password guessing on the sign-in pages"
          print "    location ~ ^/(login|setup)(/|$) {"
          print "        limit_req zone=vault_login burst=5 nodelay;"
          print "        proxy_pass http://127.0.0.1:" port ";"
          print "        proxy_set_header Host $host;"
          print "        proxy_set_header X-Forwarded-For $remote_addr;"
          print "        proxy_set_header X-Forwarded-Proto $scheme;"
          print "        proxy_set_header X-Forwarded-Host $host;"
          print "        proxy_read_timeout 120s;"
          print "    }"
          print ""
          done=1 }
        {print}' "$SITE" > "$BK/site.new" && cat "$BK/site.new" > "$SITE"; rm -f "$BK/site.new"
    fi
    if nginx -t >/dev/null 2>&1; then
      systemctl reload nginx
      grep -q "zone=vault_login" "$SITE" && ok "sign-in pages limited to 10 requests a minute per address" \
        || warn "no 'location / {' in $SITE: login rate limit not added"
    else
      nginx -t 2>&1 | tail -n 3 | sed 's/^/      /'
      nginx_restore; warn "nginx rejected the change; previous files restored"
    fi
  fi
fi

# ---- 2. fail2ban ------------------------------------------------------------------------------------------
say "fail2ban"
if apt_install fail2ban; then
  JAIL=/etc/fail2ban/jail.d/vault.local
  [ -f "$JAIL" ] && cp -p "$JAIL" "$JAIL.vault-bak-$STAMP"
  if [ -f /var/log/auth.log ]; then SSH_BACKEND=auto; else SSH_BACKEND=systemd; fi
  {
    echo "# Written by deploy/maintenance/harden.sh"
    echo "[DEFAULT]"
    echo "ignoreip = 127.0.0.1/8 ::1"
    echo "bantime  = 1d"
    echo "findtime = 10m"
    echo
    echo "[sshd]"
    echo "enabled  = true"
    echo "backend  = $SSH_BACKEND"
    echo "maxretry = 5"
    if command -v nginx >/dev/null 2>&1; then
      FILTER=/etc/fail2ban/filter.d/vault-login-limit.conf
      cat > "$FILTER" <<'FEOF'
[Definition]
failregex = ^.*limiting requests, excess:.* by zone "vault_login", client: <HOST>.*$
ignoreregex =
FEOF
      echo
      echo "# an address that keeps hitting the /login or /setup rate limit (never triggers on vault_api)"
      echo "[vault-login-limit]"
      echo "enabled  = true"
      echo "filter   = vault-login-limit"
      echo "port     = http,https"
      echo "logpath  = /var/log/nginx/error.log"
      echo "maxretry = 10"
    fi
  } > "$JAIL"
  if fail2ban-client -t >/dev/null 2>&1; then
    systemctl enable fail2ban >/dev/null 2>&1; systemctl restart fail2ban
    rm -f "$JAIL.vault-bak-$STAMP"
    ok "fail2ban: 5 failed SSH logins (or repeated login flooding) = banned for 1 day"
  else
    fail2ban-client -t 2>&1 | tail -n 3 | sed 's/^/      /'
    if [ -f "$JAIL.vault-bak-$STAMP" ]; then mv -f "$JAIL.vault-bak-$STAMP" "$JAIL"; else rm -f "$JAIL"; fi
    warn "fail2ban rejected the configuration; previous one restored"
  fi
else
  warn "could not install fail2ban (apt); try: sudo apt install fail2ban"
fi

# ---- 3. automatic security updates ------------------------------------------------------------------------
say "Automatic security updates"
if apt_install unattended-upgrades; then
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
// Written by deploy/maintenance/harden.sh: refresh package lists and install security updates every day.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  systemctl enable --now unattended-upgrades >/dev/null 2>&1 || true
  ok "security updates install automatically every day"
else
  warn "could not install unattended-upgrades (apt); try: sudo apt install unattended-upgrades"
fi

echo
if [ "$WARNED" = 1 ]; then warn "Hardening finished with warnings (see above)."; exit 2; fi
ok "Hardening done."
