#!/usr/bin/env bash
# BdREN VAULT: protect FreeRADIUS against BlastRADIUS (CVE-2024-3596).
#
# BlastRADIUS: someone on the path between a device and this server can turn a RADIUS "Reject" into an
# "Accept" by forging the MD5 that protects the packet. The fix is the Message-Authenticator attribute
# (an HMAC over the whole packet). FreeRADIUS 3.2.5 and later (and distribution packages with the fix
# back-ported) have two settings for it in radiusd.conf, section security { }:
#
#   require_message_authenticator = auto   a device that sends Message-Authenticator once must always
#                                          send it; a device that never sends it keeps working
#   limit_proxy_state = auto               same idea for the Proxy-State attribute used by the attack
#
# "auto" never locks out a device that does not send the attribute yet, so it is safe to turn on.
# FreeRADIUS with the fix also always adds Message-Authenticator to its answers, which protects every
# device that checks it.
#
# This script:
#   1. checks that this FreeRADIUS knows the settings (else: says to update it, changes nothing)
#   2. adds them to security { } in radiusd.conf (nothing to do when they are already set)
#   3. checks the configuration with "freeradius -C" and restores the old file if it is refused
#   4. restarts FreeRADIUS (not with NO_RESTART=1)
#
# Usage:  sudo bash /opt/vault/deploy/radius/enable_blastradius.sh
# Exit:   0 done or already done, 2 FreeRADIUS too old (update it), 1 error (old configuration kept)
set -uo pipefail

RAD_DIR="${RAD_DIR:-/etc/freeradius/3.0}"
CONF="$RAD_DIR/radiusd.conf"
ok()   { echo "  ok   $*"; }
fail() { echo "ERROR $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || fail "run it with sudo"
BIN="$(command -v freeradius || command -v radiusd || true)"
[ -n "$BIN" ] || fail "FreeRADIUS is not installed"
[ -f "$CONF" ] || fail "$CONF not found"
VERSION="$("$BIN" -v 2>/dev/null | grep -oE 'Version [0-9][0-9.]*' | head -n1 | cut -d' ' -f2)"

# 1. does this FreeRADIUS know the settings? Look for the name in the program and its own libraries
known=0
for f in "$BIN" $(ldd "$BIN" 2>/dev/null | awk '/freeradius|radius/ {print $3}'); do
  [ -f "$f" ] && grep -aqs "require_message_authenticator" "$f" && { known=1; break; }
done
if [ "$known" != 1 ]; then
  echo "FreeRADIUS ${VERSION:-?} has no BlastRADIUS protection (needs 3.2.5 or newer, or an updated package)." >&2
  echo "Update it, then run this script again:  sudo apt update && sudo apt install --only-upgrade freeradius" >&2
  exit 2
fi

# 2. verify and enforce both settings inside security { } (rejecting "no"/"false" or directives outside security { })
TMP="$(mktemp)"
trap 'rm -f "$TMP"' EXIT

awk '
function norm_val(line,   v) {
  sub(/#.*/, "", line)
  sub(/^[^=]*=/, "", line)
  gsub(/^[ \t]+|[ \t]+$/, "", line)
  gsub(/^["'\'']|["'\'']$/, "", line)
  return tolower(line)
}
function is_safe(val) {
  return (val == "auto" || val == "yes" || val == "true")
}
function count_char(s, ch,   t) {
  t = s
  return gsub(ch, "", t)
}
BEGIN {
  found_sec = 0; in_sec = 0; depth = 0
  has_req = 0; has_lim = 0; changed = 0
}
{
  code = $0
  sub(/#.*/, "", code)

  if (!in_sec && !found_sec && code ~ /^[ \t]*security[ \t]*\{/) {
    found_sec = 1
    in_sec = 1
    depth = count_char(code, "\\{") - count_char(code, "\\}")
    if (depth <= 0) {
      # Single-line empty/inline security { } block: expand cleanly
      sub(/\}[ \t]*$/, "", $0)
      print $0
      print "\t# BdREN VAULT: BlastRADIUS (CVE-2024-3596), see deploy/radius/enable_blastradius.sh"
      print "\trequire_message_authenticator = auto"
      print "\tlimit_proxy_state = auto"
      print "}"
      has_req = 1; has_lim = 1; changed = 1; in_sec = 0
      next
    }
    print
    next
  }

  if (in_sec) {
    opens = count_char(code, "\\{")
    closes = count_char(code, "\\}")
    next_depth = depth + opens - closes

    if (depth == 1 && opens == 0 && closes == 0) {
      if (code ~ /^[ \t]*require_message_authenticator[ \t]*=/) {
        val = norm_val($0)
        if (is_safe(val)) {
          has_req = 1
          print
        } else if (!has_req) {
          match($0, /^[ \t]*/)
          indent = substr($0, RSTART, RLENGTH)
          print indent "require_message_authenticator = auto"
          has_req = 1
          changed = 1
        } else {
          print "\t# disabled by enable_blastradius.sh: " $0
          changed = 1
        }
        next
      }
      if (code ~ /^[ \t]*limit_proxy_state[ \t]*=/) {
        val = norm_val($0)
        if (is_safe(val)) {
          has_lim = 1
          print
        } else if (!has_lim) {
          match($0, /^[ \t]*/)
          indent = substr($0, RSTART, RLENGTH)
          print indent "limit_proxy_state = auto"
          has_lim = 1
          changed = 1
        } else {
          print "\t# disabled by enable_blastradius.sh: " $0
          changed = 1
        }
        next
      }
    }

    if (next_depth <= 0) {
      if (!has_req || !has_lim) {
        print "\t# BdREN VAULT: BlastRADIUS (CVE-2024-3596), see deploy/radius/enable_blastradius.sh"
        if (!has_req) print "\trequire_message_authenticator = auto"
        if (!has_lim) print "\tlimit_proxy_state = auto"
        changed = 1
      }
      in_sec = 0
      depth = 0
      print
      next
    }

    depth = next_depth
    print
    next
  }

  print
}
END {
  if (!found_sec) exit 10
  if (!changed) exit 20
}
' "$CONF" > "$TMP"
awk_rc=$?
if [ "$awk_rc" -eq 10 ]; then
  fail "no security { } section in $CONF"
elif [ "$awk_rc" -eq 20 ]; then
  ok "BlastRADIUS protection already set in $CONF (FreeRADIUS ${VERSION:-?})"
  exit 0
elif [ "$awk_rc" -ne 0 ]; then
  fail "could not parse $CONF"
fi

BACKUP="$CONF.vault-$(date +%Y%m%d%H%M%S)"
cp -p "$CONF" "$BACKUP" || fail "could not back up $CONF"
cat "$TMP" > "$CONF" || fail "could not write $CONF"

# 3. does FreeRADIUS accept it?
if ! "$BIN" -C >/dev/null 2>&1; then
  cp -p "$BACKUP" "$CONF"
  fail "FreeRADIUS refused the new settings (check: sudo freeradius -XC); $CONF was restored"
fi
ok "BlastRADIUS protection added to $CONF (backup: $BACKUP)"

# 4. restart
if [ "${NO_RESTART:-0}" != 1 ]; then
  if systemctl restart freeradius; then ok "FreeRADIUS restarted"
  else cp -p "$BACKUP" "$CONF"; systemctl restart freeradius || true; fail "FreeRADIUS did not start; $CONF was restored"; fi
fi
exit 0
