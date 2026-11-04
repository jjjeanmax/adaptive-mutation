# Confirmed guest boundary persistence

Status: both owned units were installed, started and enabled on MTD, SOC, DMZ,
INTERNAL and EDGE on 2026-11-04. The first four nodes use `nonrouting-v1`; see the
[activation summary](validation/activation-summary-20261104.json) and
[precheck summary](validation/precheck-summary-20261104.json). Native installed
unit graphs passed verification. Both helper executions reported
`existing_verified_without_rule_changes`; a separate fresh pinned SSH connection
confirmed exact kernel policy, network, identity and installed file hashes before
enabling only the two owned units. SSH, network and business service process IDs,
invocation IDs and start timestamps remained unchanged. The separate
[EDGE activation](validation/edge-activation-summary-20261104.json) uses only
the explicitly selected `edge-services-routing-v1` profile and frozen services
batch below. Its guarded unused-UFW migration, new pinned SSH connections,
native installed graph and both helper executions passed. Its filter, routes,
owned sysctl file, all reviewed routing tunables and installed bytes were
verified unchanged, retaining IPv4/IPv6 forwarding=1/0. EDGE was not rebooted.
No guest was rebooted in that activation step. A separate authorised
[first reboot of MTD](validation/mtd-first-reboot-summary-20261104.json) then
passed with a new boot ID, current-boot loader restoration and verifier receipts,
exact policy/network/sysctl/file comparisons, and fresh pinned SSH. Native
monotonic timestamps confirm loader completion before networkd starts and
verifier completion before SSH starts. Packet-path rechecks after that reboot
remain separate. SOC, DMZ, INTERNAL and EDGE have no reboot persistence proof;
the EVE outer host was not rebooted. This is not a corporate-traffic accuracy
result.

The initial MTD operator receipt is preserved: a tuple/list comparison across
JSON transport stopped the extra fresh check after both helpers had succeeded.
The saved native snapshots were identical. Only that operator serialization was
corrected; a new connection repeated the read verification and enabled the units
without reinstalling files or restarting the helpers. Persistence source and
policy checks were unchanged.

The supported guests are SOC, EDGE, DMZ, INTERNAL and MTD. The only accepted
table is that role's existing `inet lab02_ROLE_filter`. Optional EDGE DNAT tables,
unreviewed routing, another firewall manager, DHCP management, changed NIC assignments,
new services and additional tables require a separate reviewed profile. The
helper never writes a forwarding sysctl. The default `nonrouting-v1` profile
requires IPv4/IPv6 forwarding=0 on every role, including EDGE with candidate
flows. The separately selected EDGE routing profile below is the only exception.

Native precheck found the actual SOC hostname to be `SOC-LAB02`; the enrollment
pin now uses that exact value while its CLI role remains `soc`. No guest was
renamed. It also found UFW's systemd unit active/exited and enabled on these
four nodes despite `ENABLED=no` and an inactive UFW firewall. After reviewing
the identical native vendor scripts, the operator stopped that unused manager
through its non-force disabled guard and disabled its unit. The guard returns
before hooks or iptables operations. Separate migration receipts preserve
unit/config/link metadata and prove unchanged owned table sets, fingerprints,
network inventories and fresh pinned SSH. The helper's competing-manager check
was retained. EDGE underwent the same separately recorded guarded migration
later, also requiring an exact single native non-force `ExecStop` and no unit
drop-ins. Its reviewed routing settings remained in effect throughout.

## What is pinned

The installer requires an explicit reviewed batch SHA256, normalized actual
kernel fingerprint and a root-owned local confirmation from the current boot.
It verifies that the live owned table already exists and matches before staging
anything. Enrollment records the actual guest machine ID, role hostname,
reviewed NIC/MAC/IPv4 assignments, MTU1500 and the current static main IPv4 routes.
Files must be canonical, root-owned, not group/world writable, single-link
regular files with bounded size. Unknown profile fields and JSON duplicates fail.

The kernel fingerprint excludes only nft metainfo, object handles and anonymous
counter packet/byte totals. Rule order, expressions, comments, chain hooks,
priorities and policies remain significant. Quota/other expression byte values
are retained. Unknown objects/fields, flags or refcount fields are refused.
Named sets, NAT tables, extra rules and another family's table are not implicitly
approved. The saved batch can only create the one owned table, its three
default-DROP base chains and rules; include/flush/delete/replace/update commands
are rejected. The original exact bytes are saved, without re-rendering policy.

An existing table is checked without any nft write or even a failing
`nft --check` against its already-created name. An empty ruleset is eligible for
restoration only in the early `load` phase: run `nft --check`, recheck emptiness,
execute the single atomic create batch, then verify the complete table set and
fingerprint. Failure retains state for console review; there is no flush,
rollback delete, retry or overwrite. The later `verify` phase refuses an absent
table instead of performing a late reapply on an already-networked guest.

## Boot ordering

The two units separate early protection from actual address readiness:

1. `lab02-guest-boundary-load.service` runs after local files, sysctls and udev
   settling, before `network-pre.target`. An owned systemd-networkd drop-in
   requires its successful completion before networking. All expected NICs and
   MACs must exist. Addresses/routes may still be absent at this early stage;
   anything already present must be approved. This never permits an unexpected
   address or route while waiting for networkd.
2. `lab02-guest-boundary-verify.service` runs after network-online and requires
   the loader. Netplan `optional: true` can let network-online complete before
   the approved addresses appear. The verifier therefore waits at most 30 seconds
   only for missing approved addresses/routes, with bounded native read calls.
   Unexpected MACs, interfaces, addresses, routes or forwarding fail immediately.
   It requires the exact enrolled IPv4 addresses/routes, and checks the table
   fingerprint both before and after waiting. It never restores a missing table
   during this post-network wait.
   Owned drop-ins make SSH and the role's reviewed business units require this
   verifier before starting. No inherited SSH socket is unmasked or enabled,
   and SSH is never made to require the masked socket.

Business gates currently cover the actual Apache2/ModSecurity service
(`apache2.service`) on DMZ and `lab02-api`, `lab02-db`,
`lab02-ldap`, `lab02-dns` on INTERNAL. SOC/EDGE/MTD currently add only their SSH
gates. A future collector, actuator or other listener needs a reviewed gate;
this does not claim to discover arbitrary future services automatically.
IPv6 link-local addresses may appear, as in the already-reviewed renderers;
routable IPv6 and unexpected loopback addresses are refused. There is no
continuous policy watchdog: verify again before a capture and after lifecycle
or network changes.

## Prepare a confirmation from actual local evidence

Keep a working EVE console and the current pinned SSH connection. Check that
the first-apply rollback timer is inactive and the actual fresh SSH confirmation
has completed. Preserve that original evidence. Normalize only its already
verified facts into a private, root-owned mode0600 confirmation JSON with exactly:

```text
schema_version: 1
status: "fresh_ssh_confirmed"
role: "soc" | "edge" | "dmz" | "internal" | "mtd"
table: "lab02_ROLE_filter"
boot_id: actual /proc/sys/kernel/random/boot_id
batch_sha256: SHA256 of the exact confirmed local batch
kernel_fingerprint: fingerprint of the confirmed native nft JSON
confirmed_epoch: actual guest-local confirmation time
```

This is an operator attestation backed by the preserved local confirmation,
not a helper-created success claim. The installer does not generate it, perform
first apply, stop a rollback timer or replace the separate fresh SSH check.
Do not copy a planned/synthetic receipt into these fields. The fingerprint
normalizer is exposed as `guest_boundary.fingerprint(actual_json, role)`; if it
rejects a native shape, stop for source review instead of editing the pin.

## Explicit EDGE services routing profile

`--edge-routing` during `check`/`install` selects `edge-services-routing-v1`
only for EDGE and only with the already-reviewed `services-candidate` batch
SHA256 `de0b6bbb8da43d384bbebf8cd347a84da9925b697c2c3723892d2b5672ea76dd`.
This profile requires actual IPv4 forwarding=1 and IPv6 forwarding=0. Supplying
the flag for another role, a bootstrap/DNAT/different batch or an unknown profile
is refused. The default does not infer this selection from a live sysctl.

Before enrolling that profile, separately apply and verify the reviewed EDGE
routing sysctl and its persistent owned role file, including the restrictive
IPv4 tunables that enabling ip_forward can reset. Confirm the active host/guest
boundaries, approved routed packet paths and fresh management SSH. The helper
does none of those mutations or policy approvals. It reads and checks the
enrolled forwarding value at boot after systemd-sysctl; it never enables routing.
Every other supported guest stays nonrouting. A new routing policy or batch
revision requires another source/profile review rather than changing the pin.

## Check, install files, then activate separately

Copy this directory to a canonical root-owned private reviewed directory inside
the intended guest; preserve exact hashes and LF line endings. Run as root.
The batch and confirmation are existing private local evidence, not newly
rendered substitutes. For example, with actual reviewed values substituted:

```bash
python3 install_persistence.py check dmz \
  --batch /var/lib/lab02/managed-firewall/dmz/first-apply.nft \
  --batch-sha256 ACTUAL_BATCH_SHA256 \
  --kernel-fingerprint ACTUAL_NORMALIZED_KERNEL_SHA256 \
  --confirmation /root/reviewed-dmz-current-boot-confirmation.json
```

`check` performs reads only. It requires active systemd-networkd and inactive,
disabled/masked/absent nftables/UFW/firewalld/Docker services. It never disables
another manager. SOC uses its reviewed static routes; a leftover DHCP gateway
host route is outside this persistence profile and must be reviewed beforehand.

After reviewing that result, repeat with action `install`. Every destination
must be absent, including owned drop-ins. It writes only the private enrollment,
exact batch/confirmation, one helper under `/usr/local/libexec`, the two owned
units and owned dependency drop-ins. It neither invokes nft mutation commands
nor starts/restarts/enables services. A partial installation is retained and
refused on retry; inspect it rather than overwriting files.

The installed units remain disabled until this separate activation review:

```bash
systemd-analyze verify /etc/systemd/system/lab02-guest-boundary-load.service \
  /etc/systemd/system/lab02-guest-boundary-verify.service
systemctl daemon-reload
systemctl start lab02-guest-boundary-load.service
systemctl start lab02-guest-boundary-verify.service
systemctl is-active lab02-guest-boundary-load.service lab02-guest-boundary-verify.service
```

Review the effective unit/dependency graph, including the owned networkd, SSH
and business drop-ins. Starting these helpers against the confirmed live table
must report `existing_verified_without_rule_changes`. Compare normalized native
rules before/after and open a separate fresh pinned SSH connection. Do not
restart networking or SSH for this installation. On any failure, retain the
console, existing rules and files; do not enable/reboot or flush a family.

Only after those checks pass, enable the two **owned** units for the next boot:

```bash
systemctl enable lab02-guest-boundary-load.service lab02-guest-boundary-verify.service
```

There is no generic nftables.service activation and no vendor file edit.
Do not add/remove policy to make an old pin pass. A policy or forwarding change
requires a separately reviewed migration/re-enrollment; this installer has no
update or uninstall action.

## First reboot proof and recovery

Reboot one guest only as a separately authorized maintenance step, keeping its
EVE console available. Confirm a new boot ID, both owned units' success,
network/business dependency ordering, exact native table fingerprint/table set,
NICs, addresses/routes and the explicit forwarding profile (default 0/0, or the
reviewed EDGE 1/0). Recheck fresh pinned SSH and the actual
permitted/prohibited packet paths. If an early check fails, networking or gated
services intentionally do not start; recover from the existing EVE console and
inspect the journal and saved files. No helper opens an emergency bypass or
automatically deletes the failed table. Runtime apply confirmation, installation
and first reboot verification are three different receipts.

Pure source tests, including original renderer compatibility:

```bash
python -m unittest discover -s deployment/eve-ng-network/guest-persistence -p 'test_guest_persistence.py' -v
```
