# Offline role packages and interface seeds

The new role builder extends the verified common Ubuntu image for the six
remaining compute roles of the current Lab02. It does not change the SOC pilot.
Local contract/syntax checks and the MTD pilot's successful offline build are
recorded. On 2026-11-04, the attacker, users, EDGE, DMZ and INTERNAL images also
completed successful offline builds. Their hashes, installed package states,
service masks and measured filesystem capacity are in the
[offline verification summary](../validation/role-images-offline-summary-20261104.json)
and per-role manifests. No role node was started during these builds; operating
services and actual network links need separate runtime verification.

Separate managed v3 revisions for EDGE, DMZ, INTERNAL and MTD subsequently
completed builds and read-only content checks. Their
[v3 verification summary](../validation/role-images-v3-offline-summary-20261104.json)
records the repaired native SSH dependency and all four new image hashes. The
original six role paths, previous manifests and checksums are preserved;
EXT-ATTACKER and USERS+QA retain their original images. This revision fixes
offline image preparation and does not establish running corporate services.

Upload `build-role-image.sh` and `role_image_config.py` into the same canonical
directory on the EVE host, together with the reviewed role network JSON. Supply
only the operator's public SSH key; no private key or service password belongs
in these source files. For example, after live review of the package candidates:

```bash
bash /root/lab02-role-build/build-role-image.sh edge \
  /root/lab02-management.pub \
  /root/lab02-role-build/role-profiles/edge.network.json v3
```

The optional fourth argument accepts only `v3` and selects a new
`linux-lab02-ROLE-v3` directory. Three arguments retain the original role path
for a clean host. Existing original paths and hashes remain valid; do not move
or replace a backing image used by a stopped runtime overlay.

Run one role build at a time while monitoring the storage used by EVE. An empty
global lock serializes these role builds. The verified Canonical base and common
backing image are checked before and after customization; they remain read-only.
An existing role destination or partial build stops the helper. Preserve and
inspect failures before explicitly choosing a fresh build destination; the
helper does not delete, resume or overwrite them.

Starting with v2, the builder measures and expands the new overlay's GPT root partition and
ext4 filesystem before package installation. A 12 GiB qcow2 virtual disk does
not establish 12 GiB of usable root capacity: the pinned Noble source initially
has a roughly 2.5 GiB root partition. The builder records `root-before.json` and
`root-after.json`, verifies that boot partitions are unchanged, and rejects a
partition expansion without a matching filesystem expansion. Base and common
backing images stay sealed. Earlier v1 images retain their recorded hashes;
their first-boot filesystem growth needs separate runtime verification.

The first INTERNAL transaction failed when the original root filesystem filled;
its [failure record](../validation/internal-role-image-failure-20261104.json)
identifies the retained partial. A subsequent read-only layout guard rejected
an incorrectly interpreted mountpoint map before any resize or installation;
that [preflight failure](../validation/internal-role-image-preflight-failure-20261104.json)
is retained separately. The corrected fresh v2 build measured a root partition
increase from 2,683,289,088 to 11,809,062,912 bytes, preserved all boot partitions,
and completed installation. Neither failed partial was resumed or overwritten.

| Image suffix | Requested native Ubuntu packages | Business configuration still required |
|---|---|---|
| attacker | nmap, DNS clients, netcat-openbsd | Controlled agent execution and target scope |
| users | LDAP/DB/SMB/DNS clients, WireGuard tools, Python requests | Separate normal/QA/VPN identities and approved scopes |
| edge | conntrack, WireGuard tools, Suricata; common nftables/iptables/tcpdump | Default-deny firewall, NAT, VPN keys/policy, real sensor interfaces |
| dmz | Apache2, ModSecurity module and CRS | Reviewed reverse proxy/WAF rules, TLS, upstream API and audit format |
| internal | BIND9, slapd/LDAP tools, PostgreSQL, Samba with VFS modules, Python Flask/LDAP/PostgreSQL clients | DNS zone, directory, separate service accounts, DB/file/API services and audits |
| mtd | Common Python/SSH/audit packages | Assessment receiver and fixed Lab02 configuration/schedule |

The table lists **requested package names**. Per-build inventories and read-only
verification records establish the versions installed in each sealed image.
The offline image build checks its own network, native APT availability and
non-removal simulation, then records APT policy/plan and all installed package
versions. Rebuilds against changing Ubuntu repositories are not claimed to be
byte-identical; retain the sealed image hash and package inventory used in each
experiment. Do not resolve missing packages by adding unreviewed third-party
repositories. Verify WireGuard kernel support and each enabled service at boot;
installing userspace tools does not prove a functioning VPN.

The package transaction runs inside libguestfs. No data-plane VM boots with
Internet access to install packages. `slapd/no_configuration` is preseeded true
so directory installation does not create source-controlled default credentials.
Unconfigured server daemons and VPN templates are masked in the resulting image.
EDGE keeps forwarding disabled until its reviewed firewall is applied. A fresh
NoCloud seed configures only the planned static interfaces and operator account;
it starts no scenario, attack script, traffic generator or model inference.

Managed roles bind public-key SSH to their MGMT address. `ssh.socket` is masked
so Ubuntu socket activation cannot leave an unintended listener on every NIC;
`ssh.service` waits for network-online. EXT-ATTACKER and USERS+QA have both SSH
service/alias and socket masked. Their only prepared operator path is a serial
console autologin to the local `lab02` account; select the EVE Linux **telnet**
console and verify its actual console endpoint. Console access is an operator
capability protected by the surrounding EVE management boundary. Do not expose
it to data networks or real external networks.

Managed v3 images also remove the inherited native
`ssh.service.requires/ssh.socket` symlink. A hard `Requires` on a masked socket
prevents the SSH service from starting, even when the service is enabled. The
repair accepts only the observed `/usr/lib/systemd/system/ssh.socket` target,
records its metadata, and unlinks only that dependency after enabling the
service. The vendor socket unit and `/dev/null` socket mask are retained;
unexpected links or a missing mask stop the build. Actor images retain their
SSH service and socket masks and receive no dependency repair.

Every MAC/IP in the JSON is an assigned value, not observed evidence. Set EVE's
`firstmac` explicitly and compare every actual QEMU NIC/MAC and bridge attachment
before accepting the seed. The matching is by MAC, never a guessed Linux PCI
interface name. Missing/wrong NICs can prevent SSH; do not work around that by
adding a pnet0 NIC to actors or enabling password SSH.

Before measurement, configure and test the masked services, approved and denied
paths, NTP/time alignment, real log transport and source provenance. A passive
SPAN/TAP path is a separate step; a promiscuous bridge is not proof of observing
all unicast traffic. Operator/GT control stays outside the observed data plane.
Provisioning role names and this network plan must not become Source Trust
identity assertions, attack labels or q labels. Do not feed actor-console logs
or the independent GT journal into the estimator as target endpoint evidence.
