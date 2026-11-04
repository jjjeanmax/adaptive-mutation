# Lab02 host delivery boundary

Status: the owned bridge INPUT guard was applied and native-checked on EVE7 on
2026-11-04. The [apply receipt](validation/host-guard-apply-20261104T155621Z.json),
[packet controls](validation/host-guard-packet-controls-recovered-20261104T160303Z.json)
and [USERS lifecycle check](validation/host-guard-users6-present-20261104T160508Z.json)
record the actual scope. Two permitted DMZ ARP exchanges succeeded; two EXT ARP
requests for the EVE management IP received no replies; two host-directed ICMP
frames were observed at ingress with zero matching pnet0 egress and increased
owned drop counters. The initial capture-reader timeout and recovery from the
existing PCAP are retained. No extra probe frames were sent.

These are bounded ARP/IPv4 checks, not complete IPv6/VLAN coverage or a corporate
traffic experiment. No vendor table, host forwarding or route was changed.
Guest boundaries and EDGE forwarding are separate controls. Persistence across
an EVE host reboot remains unverified; actors must not automatically start.

## Explicit EVE7 datapath review

The original `render_host_guard.py --check-runtime` still refuses this host's
veth members and existing vendor bridge tables. It was not weakened or reported
as passing. The separate `eve7_preflight.py` checks the reviewed boot fingerprint
in `eve7-reviewed-boot-20261104.json`: actual QEMU MAC/TAP bindings, the native
n0 BPF consume/drop/redirect program and reciprocal map, PUN/BUN veth peers and
bridge masters, TC hooks, vendor rules, sysctls and absence of host addresses.
It permits only explicitly selected running nodes and independently checks the
exact owned guard when present. Re-observe membership after node lifecycle
changes; source tests do not replace this native check.

## Selected layout

All six internal networks must use separate Linux bridges: EXT, DMZ, USERS,
SERVERS, MGMT and SOC-NET. The EVE host must have **no IPv4 or IPv6 address on
any of them**. This layout and the actual BPF/veth attachments were checked in
the recorded EVE7 snapshots; refresh that inventory after lifecycle changes.
Cloud0/pnet0 is the EVE management uplink and is outside this guard. Attacker and
USERS have no Cloud0 or MGMT NIC. Operator access to them uses their EVE serial
console, rather than an extra management NIC in the traffic generators.

SOC can retain its Cloud0 management uplink, with separate MGMT and SOC-NET
interfaces. The operator uses SOC as an SSH bastion through `direct-tcpip`;
the private operator key stays on Windows, and SSH agent forwarding is not
needed. SOC's IPv4/IPv6 forwarding sysctls are verified disabled. A guest
firewall still needs to enforce default-drop forwarding and an input policy
that permits operator SSH only on the Cloud0 interface; the SOC filter now has
its separate fresh-SSH confirmation receipt under `guest-policies/`. Enable
explicit MGMT collector ports only when those
services exist.
There is no EVE host address such as `10.10.40.254` to expose on MGMT.

## Why use bridge INPUT

Linux can answer ARP for an address assigned to another interface. Merely
leaving an internal bridge unnumbered is insufficient to infer isolation.
See the kernel's [ARP behavior](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html#arp-ignore-integer).

The bridge-family INPUT hook handles frames passed to the host network stack;
FORWARD handles bridge port-to-port delivery. A bridge INPUT drop therefore
blocks local delivery and host routing from these bridges without adding a
port-to-port drop policy. This distinction is described in the
[Netfilter bridge guide](https://wiki.nftables.org/wiki-nftables/index.php/Bridge_filtering).
The kernel uses a separate forwarded clone when a frame also has a local copy;
see [`br_input.c`](https://raw.githubusercontent.com/torvalds/linux/master/net/bridge/br_input.c)
and [`br_forward.c`](https://raw.githubusercontent.com/torvalds/linux/master/net/bridge/br_forward.c).
The positive ARP test below remains necessary on the installed EVE/kernel.

The single drop rule matches the actual input bridge name with `meta ibrname`.
It has no IPv4-only destination condition, so IPv6, ARP and tagged Ethernet
frames cannot evade this host-delivery boundary by using another protocol.
Interface matching and bridge hook priorities are defined in the
[nft manual](https://netfilter.org/projects/nftables/manpage.html).
This does not inspect or prohibit tags forwarded between guest ports; the
EDGE guest and explicit VLAN policy remain responsible for such traffic.

Pure bridge-family rules do not require enabling `br_netfilter`. Changing that
module or bridge sysctls globally could affect EVE/Docker rules and is outside
this helper. See the [kernel bridge documentation](https://www.kernel.org/doc/html/latest/networking/bridge.html).

## Inventory must come from the running lab

Do not calculate bridge or TAP names from EVE IDs. With EDGE's six NICs up and
IP forwarding still disabled, correlate the real API interface/network mapping,
QEMU TAP arguments and actual `ip -j -d link show` masters. Initially start no
attacker/USERS workloads. If an internal bridge is absent, collect its mapping
after its benign endpoint is present; never substitute a name from an example.

Supply one UTF-8 JSON file of at most 64 KiB. Its exact fields are:

| Field | Required value |
|---|---|
| `schema_version` | integer `1` |
| `lab_path` | `/Lab02.unl` |
| `lab_uuid` | actual canonical, nonzero UUID from the target lab |
| `observed_at_utc` | explicit UTC timestamp of this inventory |
| `mode` | `all_internal_no_host_address` |
| `networks` | object with exactly EXT, DMZ, USERS, SERVERS, MGMT, SOC-NET |

Every network object contains exactly `eve_network_id` (actual positive integer),
`ifname` (actual bridge name), `ifindex` (actual current positive integer), and
`ports` (the complete nonempty list of actual member TAP names). No guessed
inventory file is supplied. Fixture names in unit tests are not deployment
values.

`--check-runtime` verifies actual Linux bridge type, current ifindex, exact port
membership and TAP kind, and requires guarded bridges and their TAPs to have no host IP
address, including IPv6 link-local. If automatic link-local addresses exist,
review their removal/disablement **for these specific bridge devices** before
using this mode; the helper does not change sysctls or addresses. It rejects
uplink/default/Docker names and any existing bridge-family table. Unknown
existing rules are preserved for review rather than flushed or replaced.
Legacy ebtables BROUTING rules, traffic-control redirects, hardware/offload or
OVS paths need a separate review; this component does not certify those paths.

## Check and apply are separate

On the Linux EVE host, after reviewing actual inventory:

```bash
python3 render_host_guard.py /root/lab02-bridge-inventory.json --check-runtime > /root/lab02-host-guard.nft
nft --check --file /root/lab02-host-guard.nft
```

Both commands must succeed, and the generated file must contain only the six
observed bridges and one uniquely named bridge table. Review it before the
separate apply command:

```bash
nft --file /root/lab02-host-guard.nft
```

The file starts with `create table`, so an existing table causes refusal.
It never uses `flush ruleset`, changes another table, restarts networking or
edits vendor firewall files. The table is `lab02_host_` followed by the lab
UUID's 32 hexadecimal digits. Its ownership comment includes the full UUID.
The batch is installed using nft's
[atomic file transaction](https://wiki.nftables.org/wiki-nftables/index.php/Atomic_rule_replacement).
The legacy validator above refuses the current EVE7 indirect datapath. Use the
separately reviewed EVE7 preflight and retain its native receipts; do not skip
that refusal or flush vendor tables to make this example run.

Keep the created table listing, generated-file hash, inventory, kernel/nft
versions and packet-test results. The renderer is initial-apply readiness,
not an idempotent reload or an active-table health check: it refuses an existing
table even when its name matches. Recheck the observed bridge mapping and live
table before every capture and after host/node lifecycle changes.
Do not enable automatic attacker startup until guard installation order across
an EVE reboot has been verified. Do not enable the host's generic nftables
service or insert this into a vendor rules file without reviewing its flush
behavior and service order.

## Required packet checks

| Check | Required observation |
|---|---|
| Same-bridge guest ARP and permitted service connection | Peer ARP resolves and the permitted connection succeeds |
| SOC bastion to a managed guest | SSH works through SOC with the Windows-held key |
| Data-side frame to a guarded bridge's own MAC, addressed to EVE management | No reply from the hypervisor; guard counter increases |
| Attempted host-routing shortcut toward the owned Windows VMnet8 address | No matching frame egresses pnet0; guard counter increases |
| IPv6 or tagged frame for host delivery | Not delivered to host; confirm with filtered capture/counter |
| Root EVE management over pnet0 | Operator SSH/API continue working |

Use only controlled lab/host destinations, short bounded probes and capture
filters for those probes. A silent Windows firewall alone does not prove host
routing was blocked: inspect pnet0 egress. Counter growth alone is also not a
success criterion, because legitimate broadcast frames have a discarded host
copy. These counters are operator diagnostics, **not attack labels or evaluator
input**. Capture real service/sensor traffic independently.

EDGE must default-drop INPUT/FORWARD, keep data-to-MGMT forwarding prohibited,
allow only the approved EXT→DMZ and internal service flows, and have no route
or NAT rule toward pnet0/VMnet8/Internet. IPv6 is either explicitly implemented
and checked or rejected by its guest policy. No service starts merely because
a package was installed. NAT/VPN rules and identities need actual evidence;
allowlist or source-IP membership cannot stand in for authentication.

## Scoped rollback

First stop/disconnect every guest attached to these internal bridges. Inspect
the uniquely named table and verify its UUID ownership comment, exact bridge
set, one INPUT chain and one drop rule. If unexpected objects or rules exist,
stop and preserve the table for review. Only the verified owned table may be
deleted; do not flush any family or vendor table. Removal leaves no guard, so
untrusted nodes remain stopped until a replacement boundary is validated.
