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
- **Review** includes mixed or inactive ports, uncertain context and possible
  static translation ownership. Interface bindings require current IP-MIB
  confirmation; a backup-only interface never generates a finding.
- **Backup Only** is reserved for non-interface configuration evidence such
  as explicit static translation ownership. An Up IF-MIB port alone cannot
  confirm an IP binding.
- A reading older than the configured inventory interval plus five minutes
  is excluded from interface search and duplicate analysis. Failed or
  incomplete replacement polls clear the prior inventory. Disabled, replaced
  and repointed devices cannot supply current SNMP evidence.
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
