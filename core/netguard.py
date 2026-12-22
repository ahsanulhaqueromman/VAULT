"""Resolve SSH, SNMP and ping targets and reject destinations the server must never connect to.

Always refused: loopback, link-local, multicast, unspecified and reserved addresses.
By default the exact IP or hostname must be in Device Inventory. A manual CIDR policy
instead requires EVERY resolved address to fall in the configured networks.
DNS is resolved once and the chosen address is pinned for the connection.
"""
import ipaddress
import logging
import re
import socket
from functools import lru_cache

logger = logging.getLogger(__name__)


def _valid_host_input(host):
    if not isinstance(host, str):
        return False
    h = host.strip()
    if not h or h != host or len(h) > 253 or h.startswith("-"):
        return False
    return not any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in h)


def _resolve(host):
    if not _valid_host_input(host):
        return []
    try:
        return [ipaddress.ip_address(host)]
    except ValueError:
        try:
            return sorted({ipaddress.ip_address(info[4][0])
                           for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)},
                          key=lambda a: (a.version, int(a)))
        except (OSError, ValueError):
            return []


_THIS_NET = ipaddress.ip_network("0.0.0.0/8")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NUMERIC_HOST = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)(?:\.(?:0[xX][0-9a-fA-F]+|[0-9]+)){0,3}$")


def _unwrap_ips(addr):
    """Unwrap IPv6 transition/embedded addresses (ipv4-mapped, 6to4, teredo, NAT64) to inspect underlying IPv4."""
    if addr.version == 6:
        if getattr(addr, "ipv4_mapped", None):
            return [addr.ipv4_mapped]
        if getattr(addr, "sixtofour", None):
            return [addr.sixtofour]
        if getattr(addr, "teredo", None):
            return [addr.teredo[0], addr.teredo[1]]
        if addr in _NAT64:
            return [ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)]
    return [addr]


def _forbidden(addr):
    return (addr.is_loopback or addr.is_link_local or addr.is_multicast
            or addr.is_unspecified or addr.is_reserved
            or (addr.version == 4 and addr in _THIS_NET))


class _Networks(tuple):
    """Keep the original networks for show_network_policy and index exact inventory addresses."""

    def __new__(cls, entries):
        policy = super().__new__(cls, (ipaddress.ip_network(item, strict=False) for item in entries))
        policy.hosts = frozenset(n.network_address for n in policy if n.num_addresses == 1)
        policy.ranges = tuple(n for n in policy if n.num_addresses != 1)
        return policy

    def allows(self, address):
        return address in self.hosts or any(address in n for n in self.ranges)


@lru_cache(maxsize=1)
def _parse_networks(entries):
    return _Networks(entries)


def inventory_mode():
    from django.conf import settings
    entries = settings.ALLOWED_DEVICE_NETWORKS
    return len(entries) == 1 and entries[0] == "inventory"


def _inventory_hosts(hosts):
    from django.conf import settings
    from django.utils.module_loading import import_string
    return import_string(settings.DEVICE_INVENTORY_LOOKUP)(hosts)


class _Inventory:
    """An empty inventory denies every destination. Never cache membership between operations."""

    def __init__(self, hosts=None):
        self.hosts = hosts

    def contains(self, host):
        return host in (self.hosts if self.hosts is not None else _inventory_hosts([host]))


def _networks():
    """Reuse the parsed policy across polling and backup workers. Invalid entries raise ValueError."""
    from django.conf import settings
    if inventory_mode():
        return _Inventory()
    return _parse_networks(tuple(settings.ALLOWED_DEVICE_NETWORKS))


def batch_policy(hosts):
    """One database read in the caller, no database connections in the network worker pool."""
    if inventory_mode():
        return _Inventory(_inventory_hosts(list(hosts)))
    return None


def resolve_allowed_host(host, *, policy=None):
    """Return a pinned destination IP, or None for an invalid, special-use or not-allowed address."""
    try:
        networks = policy if policy is not None else _networks()
    except ValueError:
        logger.error("Invalid CIDR entry in ALLOWED_DEVICE_NETWORKS; refusing all hosts")
        return None
    if isinstance(networks, _Inventory):
        if not _valid_host_input(host) or not networks.contains(host):
            return None  # refuse even a DNS lookup for names outside the inventory
    elif not isinstance(networks, _Networks):
        return None
    addresses = _resolve(host)
    if not addresses:
        return None
    unwrapped = [u for a in addresses for u in _unwrap_ips(a)]
    if any(_forbidden(address) for address in unwrapped):
        return None
    actual = [a.ipv4_mapped if a.version == 6 and a.ipv4_mapped else a for a in addresses]
    if isinstance(networks, _Networks) and networks and not all(networks.allows(a) for a in actual):
        return None
    return str(actual[0]).split("%", 1)[0]


def may_ping(host):
    """May the ping monitor send ICMP to `host`? The same rule as SSH (resolve_allowed_host), kept cheap for a
    sweep of 20,000 devices: without an allow-list only literal special-use addresses (plus localhost and
    shorthand/octal/hex numeric IP forms) are refused and host names are not looked up; with
    DBMS_ALLOWED_NETWORKS set, the address (looked up for a host name) must lie inside it."""
    try:
        networks = _networks()
    except ValueError:
        return False                     # a broken allow-list must not silently allow everything
    if networks:
        return resolve_allowed_host(host, policy=networks) is not None
    if not _valid_host_input(host):
        return False
    low = host.strip().rstrip(".").lower()
    if low in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback") or low.endswith(".localhost"):
        return False
    try:
        unwrapped = _unwrap_ips(ipaddress.ip_address(low))
    except ValueError:
        if _NUMERIC_HOST.match(low):
            return False                 # reject shorthand / octal / hex / integer IPv4 (127.1, 2130706433, ...)
        return True                      # a host name: ping resolves it, as it always did
    return not any(_forbidden(a) for a in unwrapped)


def resolve_ping_target(host, *, policy=None):
    """Target to hand to ping/fping, or None when refused.

    With DBMS_ALLOWED_NETWORKS set, resolves once and returns the pinned IP (preventing DNS rebinding
    between check and ping). Without an allow-list, validates without DNS lookup and returns `host`.
    """
    try:
        networks = policy if policy is not None else _networks()
    except ValueError:
        return None
    if networks:
        return resolve_allowed_host(host, policy=networks)
    return host if may_ping(host) else None
