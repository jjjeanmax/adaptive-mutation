# Offline role packages and interface seeds

The new role builder extends the verified common Ubuntu image for the six
remaining compute roles of the current Lab02. It does not change the SOC pilot.
Local contract/syntax checks and the MTD pilot's successful offline build are
recorded. Each remaining role needs its own successful build manifest; a
prepared profile or an in-progress build does not establish a verified image.

Upload `build-role-image.sh` and `role_image_config.py` into the same canonical
directory on the EVE host, together with the reviewed role network JSON. Supply
only the operator's public SSH key; no private key or service password belongs
in these source files. For example, after live review of the package candidates:

```bash
bash /root/lab02-role-build/build-role-image.sh edge \
  /root/lab02-management.pub \
  /root/lab02-role-build/role-profiles/edge.network.json
```

Run one role build at a time while monitoring the storage used by EVE. An empty
global lock serializes these role builds. The verified Canonical base and common
backing image are checked before and after customization; they remain read-only.
An existing role destination or partial build stops the helper. Preserve and
inspect failures before explicitly choosing a fresh build destination; the
helper does not delete, resume or overwrite them.

| Image suffix | Requested native Ubuntu packages | Business configuration still required |
|---|---|---|
| attacker | nmap, DNS clients, netcat-openbsd | Controlled agent execution and target scope |
| users | LDAP/DB/SMB/DNS clients, WireGuard tools, Python requests | Separate normal/QA/VPN identities and approved scopes |
| edge | conntrack, WireGuard tools, Suricata; common nftables/iptables/tcpdump | Default-deny firewall, NAT, VPN keys/policy, real sensor interfaces |
| dmz | Apache2, ModSecurity module and CRS | Reviewed reverse proxy/WAF rules, TLS, upstream API and audit format |
| internal | BIND9, slapd/LDAP tools, PostgreSQL, Samba with VFS modules, Python Flask/LDAP/PostgreSQL clients | DNS zone, directory, separate service accounts, DB/file/API services and audits |
| mtd | Common Python/SSH/audit packages | Assessment receiver and fixed Lab02 configuration/schedule |

These are **requested package names**, not a claim about installed versions.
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
