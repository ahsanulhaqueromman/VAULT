# Shared syslog deployment policy and listener checks. Never source the application's .env.
# enable_firewall_sync.sh embeds these helpers in its root-owned, argument-free script.
syslog_config() {
  python3 -I - "$1" <<'PY'
from pathlib import Path
import sys

values = {}
# Match core.environment.load_dotenv's first non-empty assignment and quoting.
for raw in Path(sys.argv[1]).read_text(encoding="utf-8-sig").splitlines():
    line = raw.strip()
    if not line or line.startswith("#"):
        continue
    if line.startswith("export "):
        line = line[7:].lstrip()
    key, sep, value = line.partition("=")
    if not sep:
        continue
    key, value = key.strip(), value.strip()
    if key not in ("SYSLOG_PORT", "DBMS_SYSLOG_UDP"):
        continue
    if value and value[0] in ("'", '"'):
        end = value.find(value[0], 1)
        if end != -1 and not value[end + 1:].split("#", 1)[0].strip():
            value = value[1:end]
        else:
            value = value.split(" #", 1)[0].rstrip()
    else:
        value = value.split(" #", 1)[0].rstrip()
    if not values.get(key):
        values[key] = value
port = values.get("SYSLOG_PORT", "514")
if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
    sys.exit("SYSLOG_PORT must be 1–65535")
flag = values.get("DBMS_SYSLOG_UDP", "1").strip().lower()
if flag not in ("1", "true", "yes", "on", "0", "false", "no", "off"):
    sys.exit("Use 0 or 1 for DBMS_SYSLOG_UDP. Check the intended syslog transport.")
print(int(port), int(flag in ("1", "true", "yes", "on")))
PY
}

syslog_protocols() { if [ "$1" = 1 ]; then printf 'UDP and TCP'; else printf 'TCP only'; fi; }

# Probe the active service's MainPID and its own sockets, not merely any program on this port.
# Set SYSLOG_TCP_LISTEN / SYSLOG_UDP_LISTEN and return nonzero on uncertain observation.
syslog_probe() {
  local port="$1" pid tcp_out udp_out
  SYSLOG_TCP_LISTEN=0; SYSLOG_UDP_LISTEN=0
  systemctl is-active --quiet vault-syslog || return 1
  pid="$(systemctl show --property MainPID --value vault-syslog)" || return 1
  [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 1
  tcp_out="$(ss -H -tlnp "sport = :$port")" || return 1
  udp_out="$(ss -H -ulnp "sport = :$port")" || return 1
  if grep -Eq "(^|[,(])pid=${pid}(,|\\))" <<< "$tcp_out"; then SYSLOG_TCP_LISTEN=1; fi
  if grep -Eq "(^|[,(])pid=${pid}(,|\\))" <<< "$udp_out"; then SYSLOG_UDP_LISTEN=1; fi
  # A restart during the probe invalidates the snapshot.
  [ "$(systemctl show --property MainPID --value vault-syslog)" = "$pid" ]
}

syslog_verify_expected() {
  local port="$1" udp="$2"
  if ! syslog_probe "$port"; then
    echo "Cannot verify active vault-syslog listeners on port $port" >&2
    return 1
  fi
  if [ "$SYSLOG_TCP_LISTEN" != 1 ] || [ "$SYSLOG_UDP_LISTEN" != "$udp" ]; then
    echo "Syslog listener mismatch on $port (configured: $(syslog_protocols "$udp"); verified TCP=$SYSLOG_TCP_LISTEN UDP=$SYSLOG_UDP_LISTEN). Review service and sender policy." >&2
    return 1
  fi
}

# Normalize only simple allow tuples; reject unexpected or ambiguous managed tags.
syslog_rules() {
  python3 -I -c '
import ipaddress, shlex, sys
seen = {}
for line in sys.stdin:
    try:
        tokens = shlex.split(line)
    except ValueError:
        if "vault-syslog" in line:
            sys.exit("Unparseable managed syslog rule; review UFW manually.")
        continue
    tagged = tokens[-2:] == ["comment", "vault-syslog"]
    if not (len(tokens) >= 2 and tokens[0] == "ufw" and tokens[1] in ("allow", "deny", "reject", "limit")):
        if tagged:
            sys.exit("Unexpected managed syslog rule; review UFW manually.")
        continue
    if len(tokens) >= 4 and tokens[-2] == "comment":
        tokens = tokens[:-2]
    # UFW can replace a same-tuple rule that differs only in action, log type or comment.
    action = tokens[1]
    logged = len(tokens) > 2 and tokens[2] in ("log", "log-all")
    if tagged and (action != "allow" or logged):
        sys.exit("Unexpected managed syslog action/log rule; review UFW manually.")
    if logged:
        del tokens[2]
    # Both forms are emitted by supported UFW releases.
    if (len(tokens) == 10 and tokens[2] == "proto" and tokens[4] == "from"
            and tokens[6:9] == ["to", "any", "port"]):
        proto, address, port = tokens[3], tokens[5], tokens[9]
    elif (len(tokens) == 10 and tokens[2] == "from" and tokens[4:7] == ["to", "any", "port"]
            and tokens[8] == "proto"):
        address, port, proto = tokens[3], tokens[7], tokens[9]
    else:
        if tagged:
            sys.exit("Unexpected managed syslog rule; review UFW manually.")
        continue
    try:
        network = ipaddress.ip_network(address, strict=False)
        assert proto in ("tcp", "udp") and port.isascii() and port.isdecimal() and 1 <= int(port) <= 65535
        address = str(network.network_address) if network.num_addresses == 1 else network.with_prefixlen
    except (ValueError, AssertionError):
        if tagged:
            sys.exit("Invalid managed syslog rule; review UFW manually.")
        continue
    key = (proto, int(port), address)
    ownership = "managed" if tagged else "other" if action == "allow" else "blocked"
    if key in seen:
        if ownership == "managed" or seen[key] == "managed":
            sys.exit("Duplicate or ambiguous managed syslog rule; review UFW manually.")
        if seen[key] == "blocked":
            ownership = "blocked"
    seen[key] = ownership
for (proto, port, address), ownership in sorted(seen.items()):
    print(ownership, proto, port, address)
'
}
