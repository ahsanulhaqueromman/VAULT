"""Parse address, CIDR and partial queries for device interface readings."""
from dataclasses import dataclass
import ipaddress
import re

from domain.shared.errors import ValidationError


@dataclass(frozen=True)
class AddressQuery:
    text: str
    address: ipaddress.IPv4Address | ipaddress.IPv6Address | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    suffix: tuple[int, ...] = ()

    @property
    def suffix_text(self):
        return "." + ".".join(map(str, self.suffix)) if self.suffix else ""

    @property
    def target(self):
        return self.network or (ipaddress.ip_network(self.address) if self.address else None)


def parse_address_query(text):
    error = "Enter a valid IP address, subnet or partial IP"
    if not isinstance(text, str):
        raise ValidationError(error)
    text = text.strip()
    if not text or len(text) > 80 or "%" in text:
        raise ValidationError(error)
    try:
        if "/" in text:
            return AddressQuery(text, network=ipaddress.ip_network(text, strict=False))

        # Preserve complete compressed addresses. Only incomplete, uncompressed
        # IPv6 groups represent a prefix, e.g. 2001:db8: is a /32.
        if ":" in text and "::" not in text and "." not in text:
            prefix = text.removesuffix(":")
            bits = 16 * (1 + prefix.count(":"))
            if prefix and not prefix.startswith(":") and bits < 128:
                return AddressQuery(text, network=ipaddress.IPv6Network(f"{prefix}::/{bits}"))

        # Two or three octets match either end. A leading dot narrows this
        # to suffixes, a trailing dot to prefixes.
        partial = re.fullmatch(r"(\.?)([0-9]{1,3}(?:\.[0-9]{1,3}){0,2})(\.?)", text)
        if partial:
            leading, value, trailing = partial.groups()
            parts = value.split(".")
            if leading and (trailing or len(parts) == 1):
                raise ValueError
            padded = ".".join(parts + ["0"] * (4 - len(parts)))
            prefix = ipaddress.IPv4Network(f"{padded}/{8 * len(parts)}")
            suffix = tuple(map(int, parts)) if len(parts) > 1 and not trailing else ()
            return AddressQuery(text, network=None if leading else prefix, suffix=suffix)

        return AddressQuery(text, address=ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValidationError(error) from exc
