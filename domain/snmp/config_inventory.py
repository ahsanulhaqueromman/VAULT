"""Positive CLI grammars. Only explicit local bindings may create ownership."""

from collections import defaultdict
from dataclasses import replace
from ipaddress import IPv4Address, ip_address, ip_interface, ip_network
import re

from domain.backups.secret_masking import mask_line
from domain.snmp.route_inventory import RouteFact, config_lines, configured_routes, _words

# Hide the rest of an ambiguous credential directive, even for administrators.
_SECRET = re.compile(
    r"(?i)\b(?:[\w-]*(?:password|secret|passphrase|community|token|private-key|md5-key|auth-key)|key-string|authentication-key|psk|passwd|cipher)\b.*"
)
_PORTS = {
    "gigabitethernet": "gi",
    "gigethernet": "gi",
    "ge": "gi",
    "tengigabitethernet": "te",
    "fastethernet": "fa",
    "port-channel": "po",
    "ethernet": "eth",
    "loopback": "lo",
    "vlanif": "vlan",
    "vlan-interface": "vlan",
    "eth-trunk": "eth-trunk",
}


def port_key(value):
    name = "".join(value.lower().split())
    return re.sub(r"^[a-z-]+(?=\d)", lambda m: _PORTS.get(m[0], m[0]), name)[:120]


def safe(value):
    if not value:
        return ""
    return _SECRET.sub("<hidden>", mask_line(value.replace("\x00", "")))[:1024]


def _commands(text):
    """Flatten Junos hierarchy, preserving source lines. Join RouterOS continuations."""
    stack = []
    in_pem = False
    pending = ""
    for number, raw in enumerate(config_lines(text), 1):
        raw = pending + raw.strip()
        pending = ""
        if "-----BEGIN " in raw and "PRIVATE KEY-----" in raw:
            in_pem = True
        if in_pem:
            if "-----END " in raw:
                in_pem = False
            continue
        if not raw or raw.startswith(("# ", "! ", "/*", "##")):
            continue
        if len(raw) > 16384:
            raise ValueError("Oversized configuration line")
        if raw.endswith("\\"):
            pending = raw[:-1]
            continue
        if stack or ("{" in raw and not raw.startswith(("/", "add ", "set "))):
            for chunk in re.findall(r'(?:"[^"]*"|[^{};"])*[{};]', raw):
                label = chunk[:-1].strip()
                if chunk.endswith("{"):
                    stack.append(label)
                elif chunk.endswith("}"):
                    if stack:
                        stack.pop()
                elif label and not label.startswith("inactive:") and not any(x.startswith("inactive:") for x in stack):
                    yield number, "set " + " ".join([*stack, label]), raw
            continue
        yield number, raw.rstrip(";"), raw


def _address(token):
    try:
        return ip_interface(token.strip("[],;"))
    except ValueError:
        return None


def _span(token, mask="", *, wildcard=False, last=""):
    try:
        return _parse_span(token, mask, wildcard=wildcard, last=last)
    except ValueError:
        # A malformed mask/range must not discard unrelated valid commands.
        return None


def _parse_span(token, mask, *, wildcard, last):
    """Index a bounding prefix, retaining exact endpoints and arbitrary wildcard bits."""
    addr = _address(token)
    if not addr:
        return None
    if last or (wildcard and mask):
        if last:
            start, end = addr.ip, ip_address(last)
            bits = None
        else:
            wild = int(IPv4Address(mask))
            bits = 0xFFFFFFFF ^ wild
            start, end = IPv4Address(int(addr.ip) & bits), IPv4Address(int(addr.ip) | wild)
        if start.version != end.version or start > end:
            raise ValueError("Invalid range")
        net = ip_network((start, start.max_prefixlen - (int(start) ^ int(end)).bit_length()), strict=False)
        extra = {}
        if start != net.network_address or end != net.broadcast_address:
            extra = {"first": str(start), "last": str(end), "fixed": bits, "wildcard": mask}
        return str(net), extra
    net = ip_network(f"{addr.ip}/{mask}", strict=False) if mask else addr.network
    return str(net), {}


def _operands(words, wildcard=False):
    i = 0
    while i < len(words):
        word = words[i]
        if word.lower() in ("description", "remark", "comment", "name"):
            break
        if word.lower() in ("object-group", "object", "group-object", "address-set") and i + 1 < len(words):
            yield i, words[i + 1]
            i += 2
            continue
        if word.lower() in ("any", "any4", "any6"):
            yield i, None
        elif _address(word):
            following = words[i + 1] if i + 1 < len(words) else ""
            pair = "." in following and _address(following) and "/" not in word
            is_range = i and words[i - 1].lower() == "range" and _address(following)
            span = _span(word, last=following) if is_range else _span(word, following if pair else "", wildcard=wildcard)
            if span:
                yield i, span
            i += int(bool(pair or is_range))
        i += 1


def inventory(text, vendor="", *, bindings=None):
    """Yield independently searchable occurrences, resolving forward references after parsing."""
    if isinstance(text, str):
        text = text.replace("\x00", "")
    for route in configured_routes(text):
        yield replace(
            route,
            description=safe(route.description),
            details={**route.details, "line": safe(route.details["line"])},
        )
    if bindings is None:
        bindings = []
    descriptions, contexts, peers, objects = {}, {}, {}, defaultdict(list)
    shared, virtual_ports, references = set(), set(), []
    port = acl = remark = obj = policy = mt = local_as = family = vrf = ""
    forti, entry, parents = [], {}, []
    redundancy = ""
    for number, line, original in _commands(text):
        words = _words(line)
        if not words:
            continue
        low = [x.lower() for x in words]
        cmd = low[0]
        if cmd in ("no", "undo", "delete", "deactivate", "inactive:"):
            continue
        if cmd in ("!", "#", "exit", "quit", "end", "exit-address-family") and not forti:
            port = acl = obj = policy = remark = vrf = family = redundancy = ""
            if cmd not in ("exit-address-family", "!"):
                local_as = ""
            continue

        def after(key, default=""):
            return words[low.index(key) + 1] if key in low[:-1] else default

        def fact(span, kind, context="", interface="", desc="", owner="", **extra):
            prefix, details = span
            return RouteFact(
                prefix,
                kind,
                context,
                interface,
                description=safe(desc),
                details={"number": number, "line": safe(original), **details, **extra},
                ownership=owner,
            )

        def bind(name, raw, mask="", *, desc="", context="", role="Primary", shared_ip=False):
            try:
                ip = ip_interface(raw + ("/" + mask if mask else ""))
            except ValueError:
                return
            if not name or "%" in raw or len(name) > 120 or (mask and "." in mask and str(ip.netmask) != mask):
                return
            owner = "shared" if shared_ip else "assigned"
            if (
                ip.ip.is_unspecified
                or ip.ip.is_multicast
                or ip.ip.is_loopback
                or ip.ip.is_link_local
                or ip.ip.is_reserved
                or (ip.version == 4 and ip.ip.packed[0] == 0)
            ):
                owner = "scoped"
            bindings.append(
                fact(
                    _span(str(ip.ip)),
                    "Interface IP",
                    context,
                    name,
                    desc,
                    owner,
                    length=ip.network.prefixlen,
                    role=role,
                )
            )

        def reference(value, kind, **metadata):
            if isinstance(value, str):
                references.append((value, fact(("0.0.0.0/32", {}), kind, **metadata)))
            elif value:
                yield fact(value, kind, **metadata)

        # FortiOS edit/next blocks. Keep object values separate from policy references.
        if cmd == "config":
            parents.append(entry)
            entry = {}
            forti.append(" ".join(low[1:]))
            continue
        if forti:
            section = forti[-1]
            if cmd == "end":
                forti.pop()
                parent = parents.pop()
                if section == "ipv6" and entry.get("ip6-address") and parent:
                    parent.setdefault("_additional", []).append((entry, "ip6-address", "Primary"))
                entry = parent
            elif cmd == "edit" and len(words) > 1:
                entry = {"id": words[1]}
            elif cmd == "set" and len(words) > 2:
                entry[low[1]] = words[2:]
                entry[low[1] + "_line"] = original
                entry[low[1] + "_number"] = number
            elif cmd == "next" and "id" in entry and entry.get("status") != ["disable"]:
                name = entry["id"]
                desc = " ".join(entry.get("comments", entry.get("description", [])))
                if section == "secondaryip" and forti[-2:-1] == ["system interface"] and entry.get("ip"):
                    parents[-1].setdefault("_additional", []).append((entry, "ip", "Secondary"))
                elif section == "system interface":
                    addresses = [(entry, "ip", "Primary")] if entry.get("ip") else []
                    for record, key, role in addresses + entry.get("_additional", []):
                        original, number = record[key + "_line"], record[key + "_number"]
                        bind(name, *record[key][:2], desc=desc, context=entry.get("vrf", [""])[0], role=role)
                elif section.startswith("firewall address"):
                    values = entry.get("subnet", entry.get("ip6", []))
                    if values and (span := _span(*values[:2])):
                        original = entry.get("subnet_line", entry.get("ip6_line"))
                        number = entry.get("subnet_number", entry.get("ip6_number"))
                        objects[name].append(span)
                        yield fact(span, "Firewall Rule", desc=desc, name=name, role="Address object")
                elif section == "firewall addrgrp":
                    objects[name].extend(entry.get("member", []))
                elif section.startswith("firewall policy"):
                    for key, role in (("srcaddr", "Source"), ("dstaddr", "Destination")):
                        for value in entry.get(key, []):
                            original = entry[key + "_line"]
                            number = entry[key + "_number"]
                            yield from reference(
                                value,
                                "Firewall Rule",
                                desc=desc,
                                rule=name,
                                role=role,
                                action=entry.get("action", [""])[0],
                            )
                elif section == "firewall vip":
                    for key in ("extip", "mappedip"):
                        for value in entry.get(key, []):
                            if _address(value):
                                original = entry[key + "_line"]
                                number = entry[key + "_number"]
                                yield fact(
                                    _span(value),
                                    "NAT",
                                    name=name,
                                    role=key,
                                    owner="nat"
                                    if key == "extip" and entry.get("arp-reply") != ["disable"]
                                    else "",
                                )
                entry = {}
            continue

        # RouterOS menus with either inline or following add commands.
        if line.startswith("/"):
            menu, _, args = line.partition(" add ")
            mt = menu.lower()
            if not args:
                continue
            words = _words("add " + args)
            cmd = "add"
        if mt and cmd == "add":
            attrs = dict(w.split("=", 1) for w in words if "=" in w)
            if attrs.get("disabled") == "yes":
                continue
            desc = attrs.get("comment", "")
            if mt in ("/ip address", "/ipv6 address"):
                bind(attrs.get("interface", ""), attrs.get("address", ""), desc=desc)
            elif mt == "/interface vrrp":
                virtual_ports.add(attrs.get("name", ""))
            elif mt in ("/ip vrf", "/ip route vrf"):
                for name in attrs.get("interfaces", "").split(","):
                    contexts[name] = attrs.get("name", attrs.get("routing-mark", ""))
            elif "firewall" in mt:
                for key, value in attrs.items():
                    if key not in (
                        "src-address",
                        "dst-address",
                        "address",
                        "to-addresses",
                        "src-address-list",
                        "dst-address-list",
                    ):
                        continue
                    left, _, right = value.partition("-")
                    span = value if key.endswith("-list") else _span(left, last=right)
                    if key == "address" and span:
                        objects[attrs.get("list", "")].append(span)
                    yield from reference(
                        span,
                        "NAT" if mt.endswith(" nat") else "Firewall Rule",
                        desc=desc,
                        role=key,
                        action=attrs.get("action", ""),
                        name=attrs.get("chain", attrs.get("list", "")),
                    )
            elif mt in ("/routing bgp peer", "/routing bgp connection"):
                remote = attrs.get("remote.address", attrs.get("remote-address", ""))
                if _address(remote):
                    yield fact(
                        _span(remote),
                        "BGP Neighbor",
                        attrs.get("routing-table", ""),
                        desc=desc,
                        remote_as=attrs.get("remote.as", attrs.get("remote-as", "")),
                        local_as=attrs.get("as", ""),
                        family=attrs.get("address-families", ""),
                    )
            continue

        # Junos set and hierarchical configurations use identical paths here.
        if cmd == "set" and len(words) >= 3 and not policy:
            instance = after("routing-instances")
            if instance and "interface" in low:
                contexts[after("interface")] = instance
            elif "interfaces" in low:
                name = after("interfaces") + ("." + after("unit") if after("unit") else "")
                if "description" in low:
                    descriptions[name] = after("description")
                if "family" in low and "address" in low:
                    bind(
                        name,
                        after("address"),
                        context=instance,
                        role="Primary" if "primary" in low else "Assigned",
                    )
                    if after("virtual-address"):
                        bind(name, after("virtual-address"), context=instance, shared_ip=True, role="VRRP")
            elif "bgp" in low and after("neighbor"):
                key = (instance, after("neighbor"))
                peer = peers.setdefault(key, {})
                for field, keyword in (
                    ("remote_as", "peer-as"),
                    ("description", "description"),
                    ("family", "family"),
                ):
                    if after(keyword):
                        peer[field] = safe(after(keyword))
                if not _SECRET.search(line):
                    peer.setdefault("number", number)
                    peer.setdefault("line", safe(original))
            elif "prefix-list" in low and "policy-statement" not in low:
                for _, span in _operands(words[low.index("prefix-list") + 2 :]):
                    objects[("prefix", after("prefix-list"))].append(span)
                    yield from reference(span, "Prefix List", name=after("prefix-list"))
            elif "address-book" in low and after("address") and _address(words[-1]):
                span = _span(words[-1])
                objects[after("address")].append(span)
                yield fact(span, "Firewall Rule", name=after("address"), role="Address object")
            elif "policy-statement" in low or "firewall" in low or "security" in low:
                kind = "Route Policy" if "policy-statement" in low else "NAT" if "nat" in low else "Firewall Rule"
                for key in (
                    "route-filter",
                    "source-address",
                    "destination-address",
                    "prefix-list",
                    "next-hop",
                    "address",
                ):
                    value = after(key)
                    if value:
                        yield from reference(
                            _span(value) or value,
                            kind,
                            name=after("policy-statement") or after("filter") or after("policy"),
                            rule=after("term"),
                            role=key,
                            context=instance,
                        )
            continue

        # IOS, IOS XR, EOS, VRP, Comware, ProCurve and BDCOM.
        if len(words) > 1 and (cmd == "interface" or (cmd == "vlan" and "hp" in vendor.lower())):
            port = "".join(words[1:]) if cmd == "interface" else "Vlan" + words[1]
            acl = remark = obj = policy = local_as = vrf = family = redundancy = ""
            continue
        if port:
            if cmd in ("description", "name"):
                descriptions[port] = " ".join(words[1:])
                continue
            if re.match(
                r"(?i)^(?:(?:ip|ipv4) )?(?:vrf (?:forwarding|member)|binding vpn-instance|vpn-instance|vrf) ", line
            ):
                contexts[port] = words[-1]
                continue
            if low[:2] in (["ip", "address"], ["ipv4", "address"], ["ipv6", "address"]) and len(words) > 2:
                shared_ip = words[2].lower() == "virtual" or "anycast" in low
                idx = 3 if words[2].lower() == "virtual" else 2
                if idx < len(words) and _address(words[idx]):
                    mask = (
                        words[idx + 1]
                        if "/" not in words[idx]
                        and idx + 1 < len(words)
                        and re.fullmatch(r"[\d.]+", words[idx + 1])
                        else ""
                    )
                    bind(
                        port,
                        words[idx],
                        mask,
                        shared_ip=shared_ip,
                        role="Secondary" if {"secondary", "sub"} & set(low) else "Primary",
                    )
                continue
            if cmd == "ip" and low[1:3] == ["virtual-router", "address"]:
                for token in words[3:]:
                    if _address(token):
                        bind(port, token, shared_ip=True, role="Virtual IP")
                continue
            if "anycast-gateway" in low or "anycast" in low:
                virtual_ports.add(port)
                continue
            if redundancy and cmd in ("ip", "ipv6", "address") and len(words) > 1 and _address(words[1]):
                bind(port, words[1], shared_ip=True, role=redundancy)
                continue
            if cmd in ("standby", "vrrp", "hsrp", "glbp") and "authentication" not in low:
                redundancy = cmd.upper()
                for token in words[1:]:
                    if _address(token):
                        bind(port, token, shared_ip=True, role="Virtual IP")
                continue
        if re.match(r"^(?:router )?bgp \d+", line, re.I):
            local_as = after("bgp")
            port = acl = obj = policy = vrf = family = ""
            continue
        if cmd in ("router", "ospf", "ospfv3", "isis", "rip"):
            local_as = family = vrf = ""
        if cmd in ("address-family", "ipv4-family", "ipv6-family", "vrf"):
            vrf = after("vrf") or after("vpn-instance")
            family = " ".join(words[1:]) if cmd == "address-family" else line
            continue
        if local_as and cmd in ("neighbor", "peer") and len(words) > 2 and _address(words[1]):
            if _SECRET.search(line):
                continue
            peer = peers.setdefault((vrf, words[1]), {})
            peer.setdefault("number", number)
            if low[2] == "description":
                peer["description"] = safe(" ".join(words[3:]))
            if after("remote-as") or after("as-number"):
                peer["remote_as"] = after("remote-as") or after("as-number")
                peer["line"] = safe(original)
            peer.setdefault("line", safe(original))
            if local_as:
                peer["local_as"] = local_as
            if family:
                peer["family"] = family
            continue

        if cmd == "route" and "asa" in vendor.lower() and len(words) >= 5:
            if _address(words[4]) and (span := _span(words[2], words[3])):
                route = fact(span, "Static", interface=words[1])
                yield replace(route, next_hop=str(_address(words[4]).ip))
            continue
        if cmd in ("object", "object-group") and len(words) > 2 and low[1] == "network":
            obj = words[2]
            port = acl = policy = ""
            continue
        if obj and cmd in ("network-object", "host", "subnet", "range", "group-object"):
            for _, span in _operands(words):
                if span:
                    objects[obj].append(span)
                    if not isinstance(span, str):
                        yield fact(span, "Firewall Rule", name=obj, role="Address object")
            continue
        if low[:3] == ["ip", "nat", "pool"] and len(words) >= 6 and _address(words[4]) and _address(words[5]):
            if span := _span(words[4], last=words[5]):
                yield fact(span, "NAT", name=words[3], role="Pool")
            continue
        if "nat" in low[:3] or cmd in ("nat-static", "nat-server"):
            # Only explicit one-to-one inside-source static translations suggest ownership.
            static = (
                low[:5] == ["ip", "nat", "inside", "source", "static"] and len(words) >= 7 and _address(words[5])
            )
            for i, token in enumerate(words):
                if token in objects or (
                    i > 0 and low[i - 1] in ("static", "dynamic", "object") and not _address(token)
                ):
                    yield from reference(token, "NAT", role="Translation")
                if low[i] in ("description", "name", "comment"):
                    break
                if _address(token) and (not i or low[i - 1] != "netmask"):
                    external = (
                        static
                        and i == 6
                        and "no-alias" not in low
                        and "/" not in token
                        and not _address(token).ip.is_unspecified
                        and not _address(token).ip.is_multicast
                    )
                    yield fact(
                        _span(token),
                        "NAT",
                        after("vrf"),
                        role="Outside global" if external else "Translation",
                        owner="nat" if external else "",
                    )
            continue

        if len(words) > 2 and low[1] in ("prefix-list", "ip-prefix", "ipv6-prefix"):
            name = words[2]
            if "description" in low:
                descriptions[("prefix", name)] = " ".join(words[low.index("description") + 1 :])
                continue
            for i in range(3, len(words)):
                if _address(words[i]):
                    mask = (
                        words[i + 1]
                        if i + 1 < len(words) and words[i + 1].isdigit() and "/" not in words[i]
                        else ""
                    )
                    span = _span(words[i], mask)
                    if not span:
                        continue
                    objects[("prefix", name)].append(span)
                    yield fact(
                        span,
                        "Prefix List",
                        name=name,
                        rule=after("seq") or after("index"),
                        action=next((v for v in low if v in ("permit", "deny")), ""),
                        desc=descriptions.get(("prefix", name), ""),
                    )
            continue
        if cmd in ("route-map", "route-policy", "policy-statement") and len(words) > 1:
            policy = words[1]
            port = acl = obj = ""
            continue
        if policy and cmd in ("match", "if-match", "set", "apply", "destination"):
            for key in ("prefix-list", "ip-prefix", "ipv6-prefix"):
                if after(key):
                    yield from reference(after(key), "Route Policy", name=policy, role=key)
            for _, span in _operands(words):
                yield from reference(span, "Route Policy", name=policy)
            continue
        if (cmd in ("ip", "ipv6", "mac") and low[1:2] == ["access-list"]) or cmd == "acl":
            acl = after("name") or after("number") or words[-1]
            remark = port = policy = obj = ""
            continue
        if cmd == "access-list" and len(words) > 2:
            if acl != words[1]:
                remark = ""
            acl = words[1]
            words, low = words[2:], low[2:]
        if acl and cmd == "rule" and "description" in low and len(words) > 2:
            descriptions[("acl", acl, words[1])] = " ".join(words[low.index("description") + 1 :])
            continue
        if acl and "remark" in low and low.index("remark") <= 1:
            remark = " ".join(words[low.index("remark") + 1 :])
            continue
        if acl and ("permit" in low or "deny" in low):
            action = "permit" if "permit" in low else "deny"
            rule = after("rule") or after("line") or (words[0] if words[0].isdigit() else "")
            start = low.index(action) + 1
            for pos, (i, span) in enumerate(_operands(words[start:], wildcard="asa" not in vendor.lower())):
                role = "Destination" if pos else "Source"
                if i and low[start + i - 1] in ("source", "destination"):
                    role = low[start + i - 1].title()
                yield from reference(
                    span,
                    "Access List",
                    name=acl,
                    rule=rule,
                    action=action,
                    role=role,
                    desc=descriptions.get(("acl", acl, rule), remark),
                )
            remark = ""

    for row in bindings:
        name = row.interface
        desc = row.description or descriptions.get(name, descriptions.get(name.split(".")[0], ""))
        if row.ownership == "shared" or name in virtual_ports or re.search(r"\banycast\b", desc, re.I):
            shared.add((name, row.prefix))
    for row in bindings:
        name = row.interface
        yield replace(
            row,
            context=contexts.get(name, row.context),
            description=safe(row.description or descriptions.get(name, descriptions.get(name.split(".")[0], ""))),
            ownership="shared" if (name, row.prefix) in shared else row.ownership,
        )
    for (context, host), info in peers.items():
        if _address(host):
            yield RouteFact(
                _span(host)[0], "BGP Neighbor", context, description=info.pop("description", ""), details=info
            )

    def resolve(name):
        # Explicit traversal preserves command order and bounds work by the
        # object graph, even for cycles, deep nesting and wide sibling lists.
        seen = {name}
        pending = [iter(objects.get(name, ()))]
        while pending:
            try:
                member = next(pending[-1])
            except StopIteration:
                pending.pop()
                continue
            if isinstance(member, str):
                if member not in seen:
                    seen.add(member)
                    pending.append(iter(objects.get(member, ())))
            elif member:
                yield member

    for name, row in references:
        key = ("prefix", name) if row.details.get("role") in ("prefix-list", "ip-prefix", "ipv6-prefix") else name
        for prefix, extra in resolve(key):
            yield replace(row, prefix=prefix, details={**row.details, **extra, "object": name})


# Only expose the canonical token and line number for unclassified commands.
# No unknown command text, ownership, or inferred network coverage.
_LITERAL = re.compile(r"(?<![\w.:])([0-9a-fA-F:.]{2,45})(?![\w.:])")
_SKIP_LITERAL = re.compile(
    r"(?i)^(?:no|undo|delete|deactivate|inactive:|description|remark|comment)\b"
    r"|\b(?:auth|priv|key|authentication|securityname|psksecret|disabled=yes)\b"
)


def indexed_inventory(text, vendor="", *, bindings=None):
    """Supplement parsed commands with literal IP references on other lines."""
    # One bit per physical line, even on multi-million-line exports.
    classified = bytearray()
    for row in inventory(text, vendor, bindings=bindings):
        number = row.details.get("number", 0)
        byte, bit = divmod(number, 8)
        if byte >= len(classified):
            classified.extend(bytes(byte + 1 - len(classified)))
        classified[byte] |= 1 << bit
        yield row
    forti_secret = 0
    routeros_secret = False
    for number, command, _ in _commands(text):
        lower = command.lower()
        if lower.startswith("/"):
            routeros_secret = lower.startswith("/snmp community")
        if lower == "config system snmp community" or (forti_secret and lower.startswith("config ")):
            forti_secret += 1
        if forti_secret:
            if lower == "end":
                forti_secret -= 1
            continue
        if routeros_secret:
            continue
        byte, bit = divmod(number, 8)
        if byte < len(classified) and classified[byte] & (1 << bit):
            continue
        if "." not in command and ":" not in command:
            continue
        if _SKIP_LITERAL.search(command) or _SECRET.search(command):
            continue
        seen = set()
        for match in _LITERAL.finditer(mask_line(command)):
            token = match[1]
            if "." not in token and ":" not in token:
                continue
            try:
                host = ip_address(token)
            except ValueError:
                continue
            if host not in seen:
                seen.add(host)
                yield RouteFact(f"{host}/{host.max_prefixlen}", "IP literal", details={"number": number})
