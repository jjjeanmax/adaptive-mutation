# Guest policies for the existing Lab02

Status: SOC static-uplink policy passed native `nft --check`, was applied and
confirmed through a fresh pinned SSH connection plus four MGMT SSH banners on
2026-11-04. See [preflight](soc-native-preflight-20261104.json) and
[apply receipt](soc-live-boundary-20261104.json). The first attempt timed out on
the original SSH transport; its 90-second rollback removed only the new table.
The second attempt was confirmed within one second. The exact cause of the old
transport stall has not been independently established.

This is management-access validation, not proof of isolation by packet tests.
No boot-persistence unit was installed. EDGE services-candidate separately passed
native inventory/syntax checks and a fresh pinned SSH confirmation; see its
[preflight](edge-native-preflight-20261104.json) and
[apply receipt](edge-live-boundary-20261104.json). A separate EDGE-only
[routing rollout](edge-services-routing-live-20261104T162547Z.json) then enabled
IPv4 forwarding, after checking that exact filter and its approved source batch.
The [routing source](99-edge-services-routing.conf) sets forwarding first, then
redirect/source-route protection, strict reverse-path filtering and ARP controls
for all/default and each of the six actual interfaces. All 73 runtime values,
unchanged connected-only routes/filter, and fresh pinned SSH passed; the
90-second rollback was cancelled only after confirmation. EDGE retains only the
six observed IPv6 link-local addresses, with IPv6 forwarding/RA/redirects off.
No NAT or default route was installed. This is point-in-time configuration and
management-connectivity evidence, not a service workload or reboot test.
The separate EVE host guard is not provided by these guest rules.

The [build specification](../../../EVE_NG_BUILD_SPEC.md), existing
[role assignments](../../eve-ng/role-profiles/ROLE_NETWORK_PLAN.md) and
[SOC interface record](../../eve-ng/validation/soc-three-interface-20261104.json)
are the configuration basis. SOC interface names/MACs are recorded observations;
its static uplink `.20` is a separate migration assignment in
[`soc-static-network.json`](../../eve-ng/soc-static-network.json), outside the
VMware DHCP pool `.128`–`.254`. Verify it after migration before any apply.
EDGE's `mgmt/ext/dmz/users/servers/soc` names, MACs, addresses and connected routes
were checked on the live guest before its initial apply. No bridge names are
invented or required here.

## Default behavior and permitted flows

`render_guest_policy.py` prints an initial-creation nft batch. It never applies
rules, changes sysctls or starts services. SOC and EDGE each get separate inet
INPUT, FORWARD and OUTPUT chains, all with default DROP and a final drop counter.
Non-loopback IPv6 is dropped. Interface/address constraints precede accepts;
SOC's Cloud0 uplink admits routed replies from the explicitly enrolled DNS/NTP
endpoints, whose sources need not belong to the connected management subnet.
there is no unrestricted established-connection accept. The role profiles use
untagged, separate NICs. Guest bridges, tunnels, VLANs and additional interfaces
require a new review rather than being treated as approved paths.

| Policy | Initiator and path | Permission |
|---|---|---|
| SOC bootstrap | Windows `192.168.125.1` -> SOC `ens3`, `192.168.125.20` | TCP22, public-key SSH and stateful replies |
| Optional DHCP variant | SOC `ens3` <-> explicitly supplied DHCP server | Client UDP68/server UDP67; omitted with `--static-uplink` |
| SOC bootstrap | SOC `ens3` -> DNS `192.168.125.2` | UDP/TCP53, stateful replies |
| SOC bootstrap | SOC `ens3` -> current NTP endpoint `91.189.91.157` | UDP123, stateful replies |
| SOC bootstrap | SOC `ens4`, `10.10.40.20` -> `10.10.40.{1,4,5,7}` | TCP22 only, stateful replies; no new inbound sessions from these hosts |
| SOC bootstrap | Any interface -> another interface | DROP, including all established forwarding |
| EDGE bootstrap | SOC `10.10.40.20` -> EDGE `mgmt`, `10.10.40.1` | TCP22 and stateful replies |
| EDGE bootstrap | Any inter-segment flow | DROP |
| EDGE services candidate | EXT `198.18.0.0/24` or USERS `10.10.20.0/24` -> DMZ `10.10.10.10` | TCP443 and scoped stateful reverse traffic |
| EDGE services candidate | DMZ `10.10.10.10` -> INTERNAL `10.10.30.10` | TCP8443 and scoped stateful reverse traffic; application requires mTLS |
| EDGE services candidate | USERS `10.10.20.0/24` -> INTERNAL `10.10.30.10` | UDP/TCP53 and scoped stateful reverse traffic |
| EDGE DNAT demo candidate | EXT -> EDGE `198.18.0.1:443` | Translate destination to DMZ `10.10.10.10:443`; preserve client source |

Only loopback and related, scoped IPv4 error messages supplement these paths.
RELATED ICMP is admitted to SOC for its own management connections; EDGE can
originate related IPv4 errors for its candidate service flows. General echo
requests and forwarded ICMP errors are not enabled by this initial policy.
Validate path MTU on the actual, uniformly configured lab links before a run;
a future routed ICMP error exception needs explicit service-tuple scoping.

Both EDGE candidates prohibit forwarding **to or from MGMT and SOC-NET**, even
for existing connections. EDGE has no Cloud0 NIC, external default route,
Internet forwarding, source NAT, masquerade or NAT uplink. The optional DNAT
rule operates only between two internal lab segments. It demonstrates a real
destination translation, not source-IP sharing. Capture conntrack/NAT evidence
before making an identity-correlation claim.

The services candidate is selected explicitly; the renderer defaults to
`bootstrap`. It opens no HTTP80, remote LDAP, SMB, DB, VPN, telemetry or collector
port. LDAP is INTERNAL-loopback only and PostgreSQL uses a local Unix socket in
the separate service plan. No NTP server runs on SOC. Opening UDP123 to SOC or
collectors merely because packages might exist is outside this policy.

The Cloud0 DNS/NTP exceptions are SOC management operations. They do not provide
data-plane guests an uplink. All originating SOC processes share these narrow
exceptions; this policy does not claim to contain a privileged SOC compromise.

## Source rendering and read-only readiness checks

Keep the repository-relative layout: EDGE validation reuses
`deployment/eve-ng/role_image_config.py` and `role-profiles/edge.network.json`.
Run the following inside the intended guest from this directory, after checking
the actual addresses, MACs, guest identity and connected EVE networks:

```bash
sudo python3 render_guest_policy.py soc \
  --static-uplink --dns-server 192.168.125.2 \
  --ntp-server 91.189.91.157 --check-runtime > /root/lab02-soc-initial.nft
sudo nft --check --file /root/lab02-soc-initial.nft
```

Use a root shell for `/root` redirection, or choose an operator-owned staging
path. The endpoint values above were observed on 2026-11-04; recheck the lease,
resolver and time service before applying them. The DHCP server is not the
gateway. Renderer input requires literal IPv4 endpoints and refuses lab data
networks as Cloud0 DNS/NTP destinations. There are no guessed endpoint defaults.
`--freeze-dns` and `--freeze-ntp` are explicit alternatives when that service is
intentionally frozen; freezing NTP is not sufficient time validation for an
experiment.

For EDGE bootstrap:

```bash
sudo python3 render_guest_policy.py edge --check-runtime > /root/lab02-edge-initial.nft
sudo nft --check --file /root/lab02-edge-initial.nft
```

The readiness check runs only local read commands: `ip -j -d link`, `ip -j
address`, main IPv4 route inspection, forwarding sysctl reads and `nft -j list
tables`. It requires the exact expected MAC/name/IPv4 mapping, no extra NIC,
master or tunnel, forwarding disabled, no EDGE default route, and SOC's sole
default via `192.168.125.2` on `ens3`. The observed DHCP-added gateway host route
is accepted only with its exact interface, protocol, preferred source and link
scope. Every other unexpected host route stops for review. It refuses every existing nft table, including a
previously created owned table; it is initial readiness rather than an
idempotent updater. It does not certify IPv6 routes, other route tables, policy
routing, legacy iptables/ebtables or traffic-control programs: inspect these
separately and stop on unknown configuration.

All generated commands create only owned tables (`lab02_soc_filter`,
`lab02_edge_filter`, and optional `lab02_edge_dnat`). Existing tables cause
refusal. There is no global flush, network restart or generic nftables service
activation. After an initial apply, a subsequent policy change needs an owned
table review and a separate atomic replacement plan. Do not solve an existing
table error by flushing the host or guest ruleset. nft's `--check` checks
validity without applying changes; see the
[nft manual](https://netfilter.org/projects/nftables/manpage.html).

## SSH, DHCP, DNS and clock alignment

`00-soc-ssh.conf` is a candidate replacement for the SOC's owned authentication
and listener snippet, not an additional override assumed to win automatically.
Review every existing Include, Match and ListenAddress. OpenSSH generally uses
the first obtained value, while listener settings can accumulate. Validate both
syntax and effective configuration before a reload:

```bash
sudo sshd -t
sudo sshd -T -C user=lab02,addr=192.168.125.1,laddr=192.168.125.20,lport=22
```

Check IPv4-only listen address `.20`, public-key authentication, no root,
password, agent, remote TCP or Unix-socket forwarding, and exact PermitOpen
destinations `.40.1/.4/.5/.7:22`. `AllowTcpForwarding local` permits the
`direct-tcpip` channel used by ProxyJump without enabling IP forwarding. Use
literal target IPs and keep the private operator key on Windows; client agent
forwarding is unnecessary. These are privileged operator access restrictions,
not a sandbox for the `lab02` sudo account. See the
[OpenSSH server configuration manual](https://man.openbsd.org/sshd_config).

`90-soc-timesyncd.conf` deliberately aligns the NTP daemon with the one currently
observed permitted endpoint and declares an empty fallback setting. It is the owned
configuration for `timesyncd.conf.d`; it was installed on SOC and corrected to root-owned mode0644 so the unprivileged
time daemon can read it. The native runtime receipt confirms selection of
`91.189.91.157` and actual replies. Its empty `FallbackNTP=` still leaves a
compiled fallback name visible in `show-timesync`; the firewall permits only the
explicitly enrolled IP, so other fallback endpoints are not admitted. Per-link DHCP NTP
can add another server: inspect `networkctl status ens3` and disable DHCP NTP
in the **existing MAC-matched Cloud0 netplan definition** if necessary. Do not
create a second, guessed interface definition. Compare the effective selected
server using `timedatectl show-timesync --all` before and after the change.
The recorded Ubuntu pool member is not promised stable: deliberately re-enroll
both daemon and firewall if it becomes unavailable. Do not widen the firewall
to all UDP123 destinations as a silent fallback.

Check that systemd-resolved uses actual uplink `192.168.125.2`, and test a fresh
uncached management lookup, not just its loopback cache. For the static uplink,
verify `.20` persists and no DHCP client is active. If deliberately selecting
the optional DHCP variant, verify the enrolled address after renewal; a new
lease IP requires a reviewed listener, firewall and host-key access update. For all lab
nodes, record the clock source and measured offset/uncertainty; SOC's successful
NTP sync does not synchronize the other guests automatically.

## Apply, verify and recover later

Before any apply, preserve a local console, current SSH session, current owned
config and nft inventory. Stage a short, reviewed guest-local rollback job that
restores the previous owned SSH file and removes only the newly created owned
filter table if fresh operator access cannot be verified. Verify timer/job
existence before applying; cancel it only after a separate new SSH connection
and bastion connections succeed. No rollback/apply job is installed here.
Keep the SOC INPUT/OUTPUT firewall and sshd listener change separate so their
effect can be diagnosed. Do not perform a blanket conntrack flush.

The `99-*-boundary.conf` files are guest-only sysctl candidates. Consolidate the
selected values into the existing owned role/pilot sysctl file, preserving a
backup and checking effective values; do not install conflicting copies and
assume lexical order. Both supplied profiles keep forwarding at zero. The
kernel documents that changing `ip_forward` resets IPv4 tunables, so any later
reviewed EDGE forwarding profile must set its selected forwarding value first,
then reapply/recheck the remaining router restrictions. See
[kernel sysctl semantics](https://www.kernel.org/doc/html/latest/networking/ip-sysctl.html).

Enable IPv4 forwarding on EDGE only after its selected candidate firewall,
actual six NIC attachments, EVE host guard, target service/host policies and
return routes have passed checks. Keep IPv6 forwarding disabled. Bootstrap
firewall installation alone should leave all routing disabled. Applying the
DNAT batch does not start HTTPS, DNS, an attacker or any scenario. NAT processing
binds the first packet and subsequent packets reuse that binding; capture fresh
connections and relevant conntrack records when changing a candidate. See
[Netfilter NAT behavior](https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT)).

| Required bounded check | Expected result |
|---|---|
| Fresh Windows `.125.1` -> SOC SSH, then ProxyJump to each managed MGMT address | Works with Windows-held key; no agent forwarding |
| New TCP22 from a managed guest toward SOC MGMT or SOC-NET | Dropped; no listener or collector exposed there |
| SOC static address, uncached DNS and selected NTP exchange; DHCP renewal only for the optional variant | Exact approved endpoints work, timestamps recorded |
| SOC routing attempt between an internal segment and Cloud0 | No forwarded packet, even if a sysctl is accidentally changed |
| EDGE bootstrap inter-segment connection | Dropped with forwarding disabled and still denied by the policy |
| Selected service candidate | Only HTTPS443, mTLS8443 and USERS DNS53 succeed; application logs agree |
| IPv4 data-to-MGMT, IPv6 and unapproved data ports | Dropped; target and egress captures confirm |
| Optional fresh EXT `.1:443` DNAT connection | DMZ sees original EXT client source; conntrack records destination translation |
| Controlled data-to-Windows/Internet shortcut | No matching off-lab egress on SOC Cloud0/EVE pnet0 |

Use only owned, in-scope destinations and short probes. A missing reply is not
proof of isolation: inspect egress and target captures. Keep operator tests and
ground truth out of estimator input. Filter counters include routine rejected
traffic and are diagnostics, not attack labels.

DMZ, INTERNAL and MTD need their own interface-scoped host INPUT/OUTPUT policy.
They share MGMT directly; EDGE cannot filter that same-bridge traffic. Binding
HTTPS/DNS/API sockets to a data IP and requiring API mTLS reduces exposure but
does not resolve Linux weak-host delivery by itself. Until their policies and
negative paths are verified, this component does not establish an isolated
corporate lab or justify starting attack actors.

To roll back EDGE, first stop scenario traffic and disable its forwarding.
Inspect the exact owned table names, ownership comments and objects; remove or
replace only those verified tables. SOC rollback must preserve forwarding zero
and restore proven operator access. Unexpected objects stop the rollback for
review. No EVE-host table, Docker/vendor firewall or global nftables file is
owned by these guest candidates.
