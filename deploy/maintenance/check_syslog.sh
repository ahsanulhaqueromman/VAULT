#!/usr/bin/env bash
# Session Log: find out why a device's logs do not arrive. Read-only: changes nothing on this server.
#
# Usage:  sudo bash /opt/vault/deploy/maintenance/check_syslog.sh <device-ip> [seconds]
#
# Checks, in the order a message travels: the receiver is running and listening, the firewall lets the device
# in, the device is on NAS Clients (the receiver drops anyone else), and then listens on the wire for `seconds`
# (default 30) - every address that sends to the syslog port is listed, so a device behind NAT shows up under
# the address its messages really come from. Send a test message from the device while it listens:
#   MikroTik:  :log info "vault test"            Cisco / Huawei:  (enter and leave configuration mode)
set -uo pipefail

APP_DIR="${APP_DIR:-/opt/vault}"; ENV_FILE="${ENV_FILE:-$APP_DIR/.env}"
ok()   { printf '\033[1;32m OK\033[0m %s\n' "$*"; }
bad()  { printf '\033[1;31m  X\033[0m %s\n' "$*"; PROBLEMS=$((PROBLEMS + 1)); }
info() { printf '    %s\n' "$*"; }
die()  { printf '\033[1;31mERROR:\033[0m %s\n' "$*" >&2; exit 2; }
PROBLEMS=0

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0 <device-ip> [seconds]"
IP="${1:-}"; SECS="${2:-30}"
[ -n "$IP" ] || die "Give the device address:  sudo bash $0 <device-ip> [seconds]"
python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$IP" 2>/dev/null || die "$IP is not an IP address"
[[ "$SECS" =~ ^[0-9]+$ ]] && [ "$SECS" -ge 5 ] && [ "$SECS" -le 300 ] || die "seconds must be 5 to 300"
[ -f "$ENV_FILE" ] || die "$ENV_FILE not found"
envv() { { grep -E "^$1=" "$ENV_FILE" || true; } | tail -n1 | cut -d= -f2- | tr -d '\r' | sed -E -e 's/[[:space:]]+#.*$//' -e 's/^[[:space:]]+|[[:space:]]+$//g' -e "s/^[\"'](.*)[\"']$/\1/"; }
PORT="$(envv SYSLOG_PORT)"; PORT="${PORT:-514}"
SVC_USER="${SVC_USER:-$(stat -c %G "$ENV_FILE")}"   # group: .env is root:<service user> 640

printf '\nSession Log check for %s (UDP %s)\n\n' "$IP" "$PORT"

# 1. the receiver
if systemctl is-active --quiet vault-syslog; then
  ok "service vault-syslog is running"
else
  bad "service vault-syslog is not running. Start it:  sudo bash $APP_DIR/deploy/maintenance/enable_syslog.sh"
fi
holder="$(ss -H -ulnp "sport = :$PORT" 2>/dev/null || true)"
if [ -z "$holder" ]; then
  bad "nothing listens on UDP $PORT"
elif printf '%s' "$holder" | grep -q python; then
  ok "the receiver listens on UDP $PORT"
else
  bad "UDP $PORT is held by another program: $(printf '%s' "$holder" | grep -oE 'users:\(\("[^"]+"' | head -n1)"
fi

# 2. the firewall
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  if ufw status 2>/dev/null | grep -E "^$PORT/udp" | grep -qE "[[:space:]]${IP//./\\.}([[:space:]]|$)"; then
    ok "ufw allows UDP $PORT from $IP"
  else
    bad "ufw has no rule for UDP $PORT from $IP. Is $IP on NAS Clients? (the rules follow NAS Clients)"
  fi
else
  ok "ufw is not active (nothing blocks the port on this server)"
fi

# 3. NAS Clients: the receiver keeps messages only from those addresses
allowed="$(cd "$APP_DIR" && sudo -u "$SVC_USER" env VAULT_CHECK_IP="$IP" "$APP_DIR/.venv/bin/python" manage.py shell -c \
  "import os; from domain.commandlog.rules import is_allowed; from infrastructure.commandlog.selectors import allowed_sources; exact, nets = allowed_sources(); print('yes' if is_allowed(os.environ['VAULT_CHECK_IP'], exact, nets) else 'no')" \
  2>/dev/null | tail -n1)"
case "$allowed" in
  yes) ok "$IP is on NAS Clients: the receiver keeps its messages" ;;
  no)  bad "$IP is not on NAS Clients: the receiver drops its messages. Add it on RADIUS / AAA > NAS Clients" ;;
  *)   info "could not read NAS Clients (check the RADIUS database settings in $ENV_FILE)" ;;
esac

# 4. the wire: who really sends to the syslog port
if ! command -v tcpdump >/dev/null 2>&1; then
  info "tcpdump is not installed, so the wire cannot be checked:  sudo apt install tcpdump"
else
  printf '\n    Listening %ss on UDP %s. Send a test message from the device now.\n' "$SECS" "$PORT"
  cap="$(timeout "$SECS" tcpdump -i any -nn -l -q "udp and dst port $PORT" 2>/dev/null || true)"
  senders="$(printf '%s\n' "$cap" | grep -oE ' IP6? [0-9a-fA-F:.]+\.[0-9]+ >' | sed -E 's/^ IP6? //; s/\.[0-9]+ >$//' | sort | uniq -c | sort -rn)"
  if printf '%s\n' "$senders" | awk '{print $2}' | grep -qxF "$IP"; then
    ok "messages from $IP reach this server"
  else
    bad "no message from $IP reached this server in ${SECS}s"
    info "then the device does not send, or something on the way drops it (the device's own firewall,"
    info "a firewall or NAT in between). On a MikroTik check:"
    info "  /system logging action print detail where target=remote   (remote= this server, remote-port=$PORT)"
    info "  /system logging print where action=<that action>           (topics: account, system, info)"
    info "  /ip firewall filter print where chain=output               (nothing drops udp $PORT)"
  fi
  if [ -n "$senders" ]; then
    info "every address that sent to UDP $PORT meanwhile (count, address):"
    printf '%s\n' "$senders" | sed 's/^/      /'
    info "a device behind NAT appears under its public address: that one belongs on NAS Clients"
  fi
fi

# 5. what the receiver said about this address lately
recent="$(journalctl -u vault-syslog --since '-1 hour' --no-pager 2>/dev/null | grep -F "$IP" | tail -n 5)"
if [ -n "$recent" ]; then
  info "the receiver's log about $IP (last hour):"
  printf '%s\n' "$recent" | sed 's/^/      /'
fi

printf '\n'
if [ "$PROBLEMS" -eq 0 ]; then
  ok "nothing wrong found. Messages that arrive are on RADIUS / AAA > Session Log (a MikroTik needs topic account for logins)"
else
  printf '\033[1;31m%s problem(s) found\033[0m (above, marked X)\n' "$PROBLEMS"
fi
exit $((PROBLEMS > 0))
