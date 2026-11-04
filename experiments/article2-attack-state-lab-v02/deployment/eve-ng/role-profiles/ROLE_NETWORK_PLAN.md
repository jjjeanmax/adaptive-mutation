# Assigned interfaces for the existing seven-node Lab02

These JSON files are **planned assignments**, not observations of running
interfaces. `planned_only: true` is deliberately retained in every source
profile. No API call, bridge creation, package installation, VM start or traffic
measurement is performed by these files.

The addresses follow the existing [build specification](../../../EVE_NG_BUILD_SPEC.md).
`MGMT` is the short profile name for its `MANAGEMENT` segment. In the initial
seven-node layout, EDGE provides the gateways otherwise separated into EDGE
and CORE in the extended design. These six profiles do not modify SOC. Its
separate migration has now been verified with three interfaces: DHCP Cloud0
`192.168.125.130/24`, MGMT `10.10.40.20/24` and SOC-NET `10.10.50.10/24`.
See the [SOC verification record](../validation/soc-three-interface-20261104.json).

| Role | EVE Ethernet index: segment, assigned address | Assigned first MAC |
|---|---|---|
| EXT-ATTACKER | 0: EXT, `198.18.0.10/24` | `52:54:20:02:01:00` |
| USERS+QA | 0: USERS, `10.10.20.10/24` | `52:54:20:02:02:00` |
| EDGE | 0: MGMT, `10.10.40.1/24`; 1: EXT, `198.18.0.1/24`; 2: DMZ, `10.10.10.1/24`; 3: USERS, `10.10.20.1/24`; 4: SERVERS, `10.10.30.1/24`; 5: SOC, `10.10.50.1/24` | `52:54:20:02:03:00` |
| DMZ | 0: MGMT, `10.10.40.4/24`; 1: DMZ, `10.10.10.10/24` | `52:54:20:02:04:00` |
| INTERNAL | 0: MGMT, `10.10.40.5/24`; 1: SERVERS, `10.10.30.10/24` | `52:54:20:02:05:00` |
| MTD-CONTROLLER | 0: MGMT, `10.10.40.7/24` | `52:54:20:02:07:00` |

The array order is the configured EVE Ethernet order. A profile's `first_mac`
must be supplied explicitly to the Linux node API. Each subsequent assigned
MAC increments the final byte by its interface index. This defines the intended
configuration; it does not prove that a particular EVE runner used those MACs.
Read the created node and actual QEMU device arguments, compare every MAC and
network attachment, and record the result before treating the generated
MAC-matched netplan as applicable. Do not substitute guessed Linux NIC names.

EXT-ATTACKER and USERS+QA have no MGMT NIC. Operator control must use the EVE
console path outside the observed data networks. Do not introduce a management
NIC, attach these nodes to `pnet0`, or collect orchestration/ground-truth labels
as behavioral observations to simplify provisioning. QA/user identities remain
separate application/VPN identities even though they share one compute node.

Each named segment requires its own **internal** EVE bridge. The `SOC` profile
segment corresponds to the EVE network named `SOC-NET`. None of these
profiles requests DHCP, DNS supplied by an external network, or a route to the
real Internet. EXT uses only the benchmark range inside this lab. A default
gateway on a data NIC names the local EDGE address; it is not an Internet
uplink. Management NICs and EDGE have no default route. The target EVE host
policy must keep all six data/management bridges unnumbered and block host
delivery through its separately reviewed bridge policy; actual enforcement
still requires verification. No `10.10.40.254` address is assigned to the EVE
host in this plan. The planned operator path is Windows -> the SOC's management
uplink -> SSH direct-tcpip forwarding from SOC to managed nodes. SOC now has
a verified separate MGMT interface at `10.10.40.20/24`;
ordinary IPv4/IPv6 forwarding remains disabled. This bastion operation is
operator access, not forwarding business or attack traffic through SOC.

Network assignment is not a firewall policy. Leave forwarding disabled until
EDGE has a verified default-deny ruleset that prevents data-to-MGMT access and
limits inter-segment flows to the build specification. DMZ and INTERNAL remain
non-routing service hosts. Validate approved and denied paths, NAT/VPN behavior,
source identity joins and telemetry delivery before collecting an experiment.
No service readiness, isolated forwarding, SPAN/TAP visibility or estimator
accuracy follows from accepting a profile.
