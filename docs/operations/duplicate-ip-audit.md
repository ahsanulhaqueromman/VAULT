# Duplicate IP candidates

**Network → IP & Subnet Search** opens the [device report](#duplicate-ip-candidates-from-device-readings)
at `/ip-search`. The dashboard shortcut and old `/backups#ip-search` links open the same page.

## Duplicate IP candidates from device readings

The report compares recent SNMP observations across inventory devices.
It opens automatically before a search and returns when you select **Clear**.

Apply migrations through `snmp.0010_scoped_ipv6` during the normal release and restart
the web and worker processes. The regular SNMP inventory sweep collects address
evidence for enabled devices with credentials. **Poll SNMP** on an individual
device also updates its evidence. **Refresh** reads the saved fleet report
without sending packets. The report is available to operators and admins.

- The read-only inventory client reuses the pinned target, credential context
  and IF-MIB port list. Extra reads share a three-second deadline and a
  96-datagram budget, with no per-port requests. Missing IP evidence leaves
  the health poll usable.
- [IP-MIB](https://www.rfc-editor.org/rfc/rfc4293.html) supplies local addresses.
  The primary table requires a preferred unicast IPv4 or IPv6 address, an active
  row when row status is exposed, and an exact same-poll interface index.
  An empty modern table permits the legacy IPv4 table with matching address
  and index columns. Missing and malformed mappings, loopback addresses,
  link-local, multicast and unspecified addresses are excluded from duplicate comparisons. The legacy
  table does not expose address type or preference.
- A VLAN interface, routed physical port, aggregate or subinterface owns only
  the addresses reported on its own index. [IEEE8023-LAG-MIB](https://mibs.observium.org/mib/IEEE8023-LAG-MIB/tables)
  attachment and actor/partner operational state provide member details.
  Active IF-MIB stack edges can identify a parent or member but cannot prove
  LACP synchronization. Contradictory attachments are omitted. The Port
  column shows just the interface that owns the IP. Member ports never
  inherit the aggregate address.
- The comparison uses the latest successful inventory poll per device, within
  the configured interval (15–360 minutes) plus five minutes. A failed or
  incomplete replacement poll removes previous address evidence. Devices
  without usable assignments do not contribute to the device coverage count.
  Poll times can differ across devices.
- Groups require matching canonical IP and SNMP context on at least two
  distinct inventory devices with distinct pinned agent addresses. Matching
  contexts, including unnamed contexts, do not establish a shared VRF or
  broadcast domain. Confirm the routing domain, redundancy and anycast design
  before treating a candidate as a conflict. Two or more Up interfaces take
  priority. Search and state filters retain all peers of a matching group.


## IP & Subnet Search

Search, suggestions and duplicate checks use only saved SNMP readings. Exact host queries return assigned interfaces,
including addresses seen only once. CIDR searches return assigned hosts
inside the block. Try `::/0` for all observed IPv6 addresses, `2001:db8:`
for the first two hextets, or `2001:db8::/48` for a network. Results use
the same freshness checks as the SNMP report, with Up interfaces first.
To find text in configuration files, use **Configuration Backups → Search file contents**.

The SNMP poll verifies the IP-MIB prefix pointer against the interface,
address family and network. Legacy IPv4 masks must be contiguous. If the
device supplies no standard IPv6 address rows, the poll also checks
[IPv6-MIB](https://www.rfc-editor.org/rfc/rfc2465.html) for preferred
unicast addresses with a verified pointer to the lower IF-MIB interface.
IPv6 link-local addresses are searchable per port and excluded from
duplicate comparisons. An address with no verified mask appears without a
prefix. Apply migrations and allow an inventory poll to refresh saved data.
