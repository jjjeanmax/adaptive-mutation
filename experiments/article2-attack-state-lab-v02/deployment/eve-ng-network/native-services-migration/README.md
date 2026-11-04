# Native command-session policy migration

Status: the reviewed candidates were activated on EDGE, DMZ and INTERNAL on
2026-11-04. Native syntax, exact rule deltas, separate pinned SSH transports,
unchanged network/sysctls/services, staged helper verification and effective
boot selection passed. The original service batches, helpers and enrollment
files are retained. New guest reboot and packet/service proof remain separate.

The `validation/` receipts record later operator actions separately. Failed
confirmation and rollback receipts must be retained alongside successful ones.
`validation/migration-summary-20261104.json` is the compact record. The first
EDGE confirmation failed on unordered dependency serialization after reload;
its timed rollback restored the original boundary. A second attempt refused
the deliberately retained staging files and also rolled back. After exact
review those four owned files were preserved under a new private backup and a
fresh attempt passed. No rules or existing configuration files were deleted.

`native_migration.py` renders three exact candidates. The only additions are TCP
9443 for `198.18.0.10 → 10.10.10.10`, `10.10.20.10 → 10.10.10.10`, and
`10.10.10.10 → 10.10.30.10`, with source/destination/interface-scoped established
replies. EDGE receives six rules, DMZ six, INTERNAL two. No MGMT/SOC accept,
NAT, IPv6 accept, new route, default route, sysctl write or endpoint forwarding
is introduced. Existing 443/8443/DNS/SSH rules remain byte-for-byte present.

Candidate files end in `-native.nft`. `-replace.nft` is one transaction deleting
only the named owned table and creating the complete candidate. `-rollback.nft`
recreates the exact original service policy. Neither operation flushes the
ruleset or conntrack. Unknown additional tables or a changed baseline refuse
migration; do not broaden the rules to compensate.

## Review and staged activation

1. Start with read-only checks of the real guest identity, enrolled helper SHA,
   enrollment, exact baseline batch SHA, current kernel fingerprint, complete
   table set, NICs/MACs/IP/routes, forwarding and other firewall managers. Use
   the existing persistence helper's `verify`; keep all managed services active.
2. Copy this reviewed package and its candidate/rollback bytes into a new
   root-owned private operator directory. Save original `enrollment.json`,
   `before-kernel.json`, `base-policy.nft` in a private state directory. The
   automatic rollback trusts those protected operator copies, not input labels.
3. Run native `nft --check --file ROLE-replace.nft`. Arm a **90-second** transient
   systemd timer invoking `/usr/bin/python3 -I /ROOT_REVIEW/rollback_native.py
   /ROOT_PRIVATE_STATE` before the real nft transaction. Check the timer is
   active. Existing timers/units must be absent; never cancel another guard.
4. Apply the exact `ROLE-replace.nft` once. Keep the timer armed on errors or
   timeouts because the transaction may have committed. Read the actual table;
   `validate_kernel_delta` must prove all baseline objects are unchanged and
   exactly the expected 9443 AST rules have been added. Native syntax/AST
   compatibility still needs this live check; fixture success is not proof.
5. Within **60 seconds**, establish a separate pinned SOC→guest SSH transport.
   Correlate `SSH_CONNECTION` with an established kernel socket; require a
   different source port from the first connection, same guest boot, unchanged
   identity/network/forwarding and exact candidate kernel. Save a fresh
   confirmation with the same schema as the original persistence installer:
   `schema_version,status,role,table,boot_id,batch_sha256,kernel_fingerprint,
   confirmed_epoch`. Status is `fresh_ssh_confirmed`. This is operator evidence,
   not native attack evidence and not an assertion supplied by a workload.
   Systemd `Requires/Wants/After/Before` values are unordered dependency sets;
   compare their token sets. Compare all other lifecycle properties literally,
   including actual MainPID and InvocationID. A daemon-reload can reorder the
   same dependencies without restarting any service.
6. `persistence_payload(...)` validates the old enrollment, exact kernel delta
   and candidate confirmation, then constructs a new helper/config release.
   `stage_new_configuration(payload)` writes **only absent** versioned helper
   and config paths. It returns the two unit override payloads without writing
   them. Existing partial destinations refuse overwrite and remain for review.
7. In a fresh transport verify the staged helper against the actual current
   kernel/network (`...guest-boundary-native-v1.py verify`). Publish only the
   two returned `70-lab02-native-v1.conf` overrides using exclusive creation;
   require absent overrides before beginning. Run `systemd-analyze verify` and
   `daemon-reload`, and independently check both units' actual `ExecStart`, all
   existing network/SSH/business dependency gates and the native helper output.
   **Do not disable or bypass either verifier.** Existing unit names/enabling
   stay in use; no SSH/network/business restart is required for this migration.
8. Cancel only this migration's timer after both kernel and boot-selection
   verification complete before the 60-second deadline. If any check fails,
   leave rollback armed. `rollback_native.py` restores only the exact owned
   original table and removes only byte-matching owned override files; foreign
   rules/overrides are preserved for console review. It retains versioned files.
   A failed attempt can therefore leave a complete staged versioned config
   after rollback. Do not automatically overwrite or rerun its installation:
   review the protected files and preserve them before an explicit new attempt.

The generated helper is derived from exact source SHA
`4c173cda0034c6397a123b561f4eb0d747a1588310f9e28e10999aac53b501b8`
with three fixed literal replacements: new config directory, new helper path,
and the reviewed EDGE candidate SHA for its existing routing profile. The old
helper and old enrollment never change. The new EDGE helper still requires
IPv4 forwarding=1, IPv6 forwarding=0; DMZ/INTERNAL require 0/0. The helper never
writes sysctls or reapplies a table during late verification.

## Packet and service proof after activation

First prove the existing USERS→DMZ:443→INTERNAL:8443→LDAP/Unix DB transaction and
USERS→INTERNAL DNS remain successful. Then require an authenticated native
session on each permitted 9443 direction, actual target journal/audit evidence,
and denied controls for direct USERS/EXT→INTERNAL:9443, MGMT/SOC destinations,
wrong source address and IPv6. A successful TCP connection alone proves neither
native authentication nor q3/q4. Do not send a native client request until its
target audit/clock capture is ready. Service enablement and reboot persistence
are separate measured steps, not inferred from this source package.

Offline verification:

```powershell
& '..\..\.venv\Scripts\python.exe' -m unittest discover -s tests -p test_native_policy_migration.py -v
```
