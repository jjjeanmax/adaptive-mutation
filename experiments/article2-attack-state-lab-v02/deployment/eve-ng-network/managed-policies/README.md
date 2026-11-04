# Managed guest boundaries: DMZ, INTERNAL, MTD

Status: **DMZ/INTERNAL service candidates and MTD bootstrap are applied and
confirmed through fresh pinned SSH sessions**. Native `nft --check`, runtime
inventory and the confirmation guard passed; see the
[live record](validation/target-live-20261104.json). Six source fixtures also pass.
Complete positive/negative data-path tests remain necessary before claiming
isolation. No boot-persistence unit is installed here.

Both policies drop input, output and forwarding by default. They permit
loopback and management SSH **only from SOC `10.10.40.20`** to the role's MGMT
address. Replies remain restricted to the reverse interface/address/service
tuple; there is no unrestricted established/related accept. External IPv6 is
dropped even if an observed `fe80::/64` address still exists. The renderer does
not change netplan, addresses, routing or IPv4/IPv6 forwarding sysctls.

`bootstrap` adds no data service accepts. After service/EDGE review,
`services-candidate` permits only this first service matrix:

| Target | Initiating path and role-local interface |
|---|---|
| DMZ | `198.18.0.0/24` or `10.10.20.0/24` → `10.10.10.10:443/TCP`, input `dmz` |
| DMZ | `10.10.10.10` → `10.10.30.10:8443/TCP`, output `dmz` |
| INTERNAL | `10.10.10.10` → `10.10.30.10:8443/TCP`, input `servers` |
| INTERNAL | `10.10.20.0/24` → `10.10.30.10:53/UDP,TCP`, input `servers` |
| MTD | Management SSH only; no assessment receiver exists yet |

Local LDAP at `127.0.0.1:389` uses loopback. PostgreSQL uses a local Unix socket
and needs no network firewall port. No DNS/NTP collector, VPN, SMB, remote LDAP,
database TCP listener or data SSH exception is introduced. Related IPv4 error
messages may arrive only from the local data gateway to the local data address.
No NAT, masquerade or Internet uplink exists in these batches.

The `iifname`/`oifname` checks matter: a socket bound to a data IP alone does not
prevent Linux weak-host delivery through a management NIC. Keep the EVE host
guard and EDGE routed boundary as separate controls. Do not enable ordinary
forwarding on these three multihomed managed guests.

## Render and inspect on the intended guest

Copy `render_managed_policy.py` and `first_apply.py` together into a root-owned
private directory on that guest. The renderer is self-contained; its fixed
contract is checked against the separate role-image network plans by a source
test. It still refuses mismatched actual NICs/MACs/IPs/routes or forwarding,
including unexpected interfaces, an uplink or routable IPv6.

```bash
python3 render_managed_policy.py dmz --policy services-candidate --check-runtime
```

Rendering is deterministic and can be repeated without network changes. There
is deliberately no implicit update/flush path. First apply refuses **any existing
nft table**, including a previous successful apply; inspect and retain it rather
than overwriting rules. Review any legacy iptables rules independently as well.

## First apply with a timed rollback

Keep the EVE console available. Use the already pinned operator SSH path through
SOC. The helper requires the inherited `SSH_CONNECTION` to identify
`SOC:client-port → this-role-MGMT:22`, and verifies a matching established kernel
socket. When using sudo, preserve only that transport variable:

```bash
sudo --preserve-env=SSH_CONNECTION python3 first_apply.py prepare dmz --policy services-candidate
```

Use `internal` or `mtd` only on that specific guest. The helper verifies runtime
inventory, refuses existing nft tables, saves the deterministic batch under
`/var/lib/lab02/managed-firewall/ROLE/`, runs `nft --check`, and arms the distinct
`lab02-ROLE-firewall-rollback.timer` **before** its atomic `create table` batch.
After 90 seconds, that timer deletes only this helper's new `inet` table, restoring
the prior empty nft state. It never flushes another table or changes SSH units.
Do not reuse or manually replace that table name while its rollback is pending.

Immediately open a **fresh, separate pinned SSH connection through SOC**, then
confirm within 60 seconds:

```bash
sudo --preserve-env=SSH_CONNECTION python3 first_apply.py confirm dmz
```

A second command channel on the original SSH connection is insufficient. The
helper checks the new transport, current boot, actual inventory, expected table
set and a kernel-rule fingerprint that ignores only counters/handles. It stops
the rollback timer only after those checks pass and records confirmation. It
keeps a 30-second margin before the timer's deadline. A failed check leaves the
timer in place; do not work around it by broadening rules or reusing a session.

If SSH fails, wait at least 90 seconds and recover through the EVE console. Check
the timer/service journal and retained pending evidence. The prior empty nft
state is restored by deleting only the new role table. If a manual rollback is
needed from the console, first verify that the table is this exact attempted
policy, then use `nft delete table inet lab02_ROLE_filter`; never use
`flush ruleset`. Stop that specific timer only after resolving the attempt.

No automatic retry overwrites retained directories, rollback units or receipts.
An interrupted attempt needs inspection and explicit archival before a fresh
generation. Do not present source-level fixture tests or a successful apply as
packet-path validation. A guest reboot also loses these nonpersistent rules;
do not start experiments after a reboot until runtime rules are re-established
and verified. Install persistence only as a separate reviewed step with a boot
ordering/recovery plan, retaining the corrected management SSH service/socket
boundary rather than reintroducing its inherited masked-socket dependency.
