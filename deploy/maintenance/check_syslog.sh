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
source "$APP_DIR/deploy/lib/syslog.sh"
policy="$(syslog_config "$ENV_FILE")" || die "invalid syslog configuration in $ENV_FILE"
read -r PORT SYSLOG_UDP <<< "$policy"
PROTOCOLS="$(syslog_protocols "$SYSLOG_UDP")"
SVC_USER="${SVC_USER:-$(stat -c %G "$ENV_FILE")}"   # group: .env is root:<service user> 640

printf '\nSession Log check for %s (%s port %s)\n\n' "$IP" "$PROTOCOLS" "$PORT"

# 1. configured transports and independently verified receiver-owned sockets.
info "configured: $PROTOCOLS on port $PORT"
if syslog_verify_expected "$PORT" "$SYSLOG_UDP"; then
  ok "receiver verified: $PROTOCOLS on port $PORT"
else
  bad "configured listeners could not be verified. Review vault-syslog service and journal."
fi

# 2. Managed or exact simple allowed rules; rule presence is not a packet-level reachability test.
if command -v ufw >/dev/null 2>&1; then
  firewall_state="$(LC_ALL=C ufw status 2>/dev/null)" || firewall_state=unknown
else
  firewall_state="Status: unavailable"
fi
if grep -qx "Status: active" <<< "$firewall_state"; then
  if added_rules="$(ufw show added)" && parsed_log="$(printf '%s\n' "$added_rules" | syslog_rules)"; then
    protocols=(tcp)
    if [ "$SYSLOG_UDP" = 1 ]; then protocols+=(udp); fi
    for proto in "${protocols[@]}"; do
      if printf '%s\n' "$parsed_log" | python3 -I -c '
import ipaddress, sys
device, proto, port = ipaddress.ip_address(sys.argv[1]), sys.argv[2], int(sys.argv[3])
for line in sys.stdin:
    ownership, transport, n, address = line.split()
    if ownership != "blocked" and transport == proto and int(n) == port and device in ipaddress.ip_network(address):
        sys.exit(0)
sys.exit(1)
' "$IP" "$proto" "$PORT"; then
        ok "UFW has a matching simple $proto allow rule on port $PORT for $IP"
      else
        bad "No matching simple $proto allow rule for $IP on $PORT; review UFW rules and NAS Clients."
      fi
    done
    info "Rule existence does not prove reachability. Review ordering, broader unmanaged rules and network firewalls."
  else
    bad "Could not inspect UFW allow rules."
  fi
elif grep -qxE "Status: (inactive|unavailable)" <<< "$firewall_state"; then
  info "UFW is not active; managed rules are not enforced. Other firewalls may still block traffic."
else
  bad "Could not determine UFW status."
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
  printf '\n    Listening %ss on %s port %s. Send a test message from the device now.\n' "$SECS" "$PROTOCOLS" "$PORT"
  if [ "$SYSLOG_UDP" = 1 ]; then capture_filter="(udp or tcp) and dst port $PORT"; else capture_filter="tcp and dst port $PORT"; fi
  cap="$(timeout "$SECS" tcpdump -i any -nn -l -q "$capture_filter" 2>/dev/null || true)"
  senders="$(printf '%s\n' "$cap" | grep -oE ' IP6? [0-9a-fA-F:.]+\.[0-9]+ >' | sed -E 's/^ IP6? //; s/\.[0-9]+ >$//' | sort | uniq -c | sort -rn)"
  if grep -qxF "$IP" <<< "$(awk '{print $2}' <<< "$senders")"; then
    ok "packets from $IP reach this server (check Session Log for accepted messages)"
  else
    bad "no matching packet from $IP reached this server in ${SECS}s"
    info "then the device does not send, or something on the way drops it (the device's own firewall,"
    info "a firewall or NAT in between). On a MikroTik check:"
    info "  /system logging action print detail where target=remote   (remote= this server, remote-port=$PORT)"
    info "  /system logging print where action=<that action>           (topics: account, system, info)"
    info "  /ip firewall filter print where chain=output               (check configured transports on $PORT)"
  fi
  if [ -n "$senders" ]; then
    info "addresses that sent packets to $PROTOCOLS on $PORT meanwhile (packet count, address):"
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
  ok "No problem observed in completed checks; confirm expected records on RADIUS / AAA > Session Log."
else
  printf '\033[1;31m%s problem(s) found\033[0m (above, marked X)\n' "$PROBLEMS"
fi
exit $((PROBLEMS > 0))
