# Duplicate IP investigation

Open **Network → IP & Subnet Search** as an operator or administrator.
The Duplicate IP report covers the fleet and retains its own filter and page
when you search. Changing the filter never sends a packet. The list shows
10, 50 or 100 complete groups, each keyed by canonical address and routing
context. IPv6 link-local device reports also include the agent and interface
scope in the key.

## Reading the evidence

- **High Risk** applies when a device currently reports a duplicate unicast
  address, or at least two distinct pinned agents report eligible bindings
  on Up ports in the same recorded context. Only the first case is a device
  declaration. The second is a candidate requiring investigation.
- **Review** includes matching configured owners across devices with no
  confirming readings, mixed or inactive ports, stale readings, uncertain
  context and possible static translation ownership.
- **Backup Only** means there is no current IP-MIB confirmation on the same
  device, port and address in a compatible context. A current IF-MIB port
  observation can appear separately. An Up port alone cannot confirm an IP.
- **Stale** means the last successful reading is older than the inventory
  interval plus five minutes. Eligible readings remain available for review
  for up to seven days. Failed or incomplete replacement polls clear the
  prior inventory. Disabled, replaced and repointed devices cannot supply
  current SNMP evidence.
- **Missing** shows devices without current IP readings and their last poll,
  including disabled, failed, stale and empty readings. Check the indexed
  backup count and recent route coverage separately.

The comparison keeps the newest observation of each agent, context and
interface index, including secondary addresses. Multiple inventory aliases
or ports on one agent cannot establish a conflict by themselves. A LAG
member never inherits its parent's address. Static destinations, ordinary
next hops, BGP advertisements and neighbors, ACLs, policy matches, firewall
objects and NAT pools never establish ownership. Explicit one-to-one IOS
inside-source static global addresses and FortiOS VIPs with ARP reply
enabled can support Review. An installed route alone cannot establish who
owns the destination.

Named contexts compare exactly. An unnamed poll can inherit a configured
VRF from a matching binding. The unnamed default context is compared across
devices. Equal names and unnamed contexts do not prove L2 connectivity.
Recognized VRRP, HSRP, GLBP, virtual-router and anycast bindings are excluded
unless the agent explicitly reports a duplicate. Unmarked intentional sharing
and locally reused VRF names still need operator verification.

Before remediation compare the original backup date and polling times,
check the interface and routing instance on each device, and verify any
redundancy or anycast design. VAULT makes no device changes.

See [Indexing and validation](ip-subnet-search-feature.md) for collection
limits, background behavior and test instructions.
