# Duplicate IP investigation

Open **Tools → IP & DAD Search** as an operator or administrator.
The Duplicate IP report covers the fleet and retains its own filter and page
when you search. Changing the filter never sends a packet. The list shows
10, 50 or 100 complete groups, each keyed by canonical address and routing
context. IPv6 link-local device reports also include the agent and interface
scope in the key.

**All** shows current High Risk and Review findings. **Review** narrows
the list to items that need investigation. **Ignored** lists router pairs
you can restore. To see only High Risk findings, select **High Risk** on
the dashboard DAD card. Select **All** to return to the full list.

Each page reads the current database snapshot. When live or backup groups
change rank or enter or leave the result between pages, the report warns
that some rows may have moved. Use **Refresh** to review from page 1.
If a page request fails, check the warning before acting on any previous
results still displayed.

Some routers expose IPv6 in the modern address table and IPv4 only in the
legacy table. VAULT checks the legacy IPv4 table when the modern table
contains only IPv6 rows. It also checks the older IPv6 table for global
addresses when modern IPv6 entries are limited to link-local addresses.
These checks share the existing poll budget and uptime checks. Missing or
incomplete SNMP data can still hide a conflict. A timeout in one fallback
does not discard verified results from the other family. The same 96-packet,
three-second budget covers the address checks. A partial modern family cannot
be filled with unverified addresses from its older table.

## Reading the evidence

- **High Risk** applies when a device currently reports a duplicate unicast
  address, or at least two distinct pinned agents report eligible bindings
  on Up ports in the same recorded context. Only the first case is a device
  declaration. The second is a candidate requiring investigation.
- **Review** includes mixed or inactive ports, uncertain context and possible
  static translation ownership. Interface bindings require current IP-MIB
  confirmation for live findings. A port being Up cannot confirm an IP.
- The API's `tier=backup` compares explicit interface assignments from the latest
  eligible backup of each device. It excludes shared and scoped addresses,
  policies and routes. A finding here has no effect on live alerts. Check
  dates and VRFs before acting. **Backup Only** denotes configuration
  evidence, including possible static NAT ownership in the live Review list.
- A reading older than the configured inventory interval plus five minutes
  is excluded from live interface search and active duplicate analysis. Failed or
  incomplete replacement polls clear the prior inventory. Disabled, replaced
  and repointed devices cannot supply current SNMP evidence.
- **Missing** shows devices without current IP readings and their last poll,
  including disabled, failed, stale and empty readings. Check the indexed
  backup count separately. Route and BGP search only use the latest valid indexed backup.
- **Coverage** shows IPv4 and IPv6 separately. Full means that both families
  returned address readings without detected gaps. Partial means that at least
  one reading is available but one or both families are unverified. A router
  with only IPv4 configured can therefore appear as Partial. A clean empty
  walk is distinct from an explicit unsupported-object response in the SNMP
  view, a timeout, or a malformed or incomplete table. Earlier polls have
  unknown coverage until the next ordinary inventory poll.
- **Legacy IPv4** lists devices with at least one fresh address from
  `ipAddrTable`. They can also have verified IPv6. These dialogs read the
  database without starting another SNMP poll.

## Missing and intentionally shared addresses

Use the **IP or CIDR** filter inside Duplicate Address Detection to narrow
the selected report. **Reset** clears it independently of the main search.

When readings lapse or a family is incomplete, **All** shows **Verification pending** separately
(`tier=pending`). Last known members and observation times are paged independently.
These groups never increase live counts or generate alerts. The next full
analysis retires the warning after fresh readings for that same address
family rule out the duplicate on the original routers.
Ignored pairs, replaced devices and disabled endpoints are excluded.

The history API (`tier=history`) keeps one observation per canonical IP, context and scope. The
worker records live findings and the report records complete live groups
seen between worker passes. Last seen is the time of comparison, in
Bangladesh time. A later observation updates the earlier entry. Loss of
a reading, a failed refresh or an ignored pair does not erase the record.
History includes active and past findings, with the previous router names,
management addresses and ports. It has no automatic expiry and starts after
upgrade. A past finding cannot itself generate an alert.

Use **Ignore pair** on a current two-device candidate
to acknowledge intentional sharing. Verify both routers and the context in
the confirmation dialog. Operators and administrators can apply this
fleet-wide rule. It affects active reports, alerts and backup review. IP
search and recorded history remain available. A third device, another VRF, a
management address mismatch, a recorded device replacement or an explicit
device-reported duplicate bypasses suppression. **Ignored → Restore**
removes the rule. Both actions are audited.

## Comparison rules

The comparison keeps the newest observation of each agent, context and
interface index, including secondary addresses. Multiple inventory aliases
or ports on one agent cannot establish a conflict by themselves. A LAG
member never inherits its parent's address. Static destinations, ordinary
next hops, BGP advertisements and neighbors, ACLs, policy matches, firewall
objects and NAT pools never establish ownership. Explicit one-to-one IOS
inside-source static global addresses and FortiOS VIPs with ARP reply
enabled can support Review. An installed route alone cannot establish who
owns the destination.

Named contexts compare exactly. Only a backup captured at or after the
current matching SNMP observation may supplement its routing context or
shared-address metadata. An older backup never adds or overrides an
interface assignment. The unnamed default context is compared across
devices. Equal names and unnamed contexts do not prove L2 connectivity.
Recognized VRRP, HSRP, GLBP, virtual-router and anycast bindings are excluded
unless the agent explicitly reports a duplicate. Unmarked intentional sharing
and locally reused VRF names still need operator verification.

Before remediation compare the original backup date and polling times,
check the interface and routing instance on each device, and verify any
redundancy or anycast design. VAULT makes no device changes.

See [Indexing and validation](ip-subnet-search-feature.md) for collection
limits, background behavior and test instructions.
