"""Shared literal IP validation for device and network service inputs."""
import ipaddress


def is_single_ip(value):
    """Accept one IPv4 or IPv6 address, excluding networks and hostnames."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
