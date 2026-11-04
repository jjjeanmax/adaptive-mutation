# Private cohort materials

`provision_materials.py` is a local material preparer, not a rollout command.
Default execution prints a plan and creates nothing. Copy the reviewed helper
and `authz_context.py` to the EVE operator host (or preserve their repository
layout). Only explicit `--apply` as EVE root creates a new timestamped directory
below `/root`, with directories0700/files0600. The existing enrolled TLS CA is
read only; its key never appears in the output. A separate new Ed25519 issuer
signs authorization registries. OpenSSL is the only crypto executable needed.

```text
python3 provision_materials.py
python3 provision_materials.py --apply --start-epoch ACTUAL_REVIEWED_FUTURE_EPOCH --case-seconds 90
```

Choose the actual future epoch after reviewing deployment readiness and measured
clock offsets; slots are real authorization time windows, not invented event
timestamps. Expired slots require a new reviewed material bundle. Never edit
captured occurrence/receipt times to reuse a slot. Defaults schedule 39 slots,
13 per cohort. The execution order is train, validation, then held-out test.
Freeze fitting/selection before the test cohort is opened for scoring.

The six new LDAP accounts are `emp_tr/qa_tr`, `emp_va/qa_va`, `emp_te/qa_te`.
The add-only LDIF contains neither base suffix/ou entries nor Alice/Bob, and
does not replace/delete any account. Current LDAP config has no configured
administrative bind DN: LDAP/MDB rollout needs its own root-reviewed backup,
absence checks and add-only procedure. No LDAP/PG/service command runs here.
PG item provisioning, if wanted, is also a separate root step.

Six new clientAuth leaves represent `qa_*` and distinct `dmz_svc_*` principals.
Activate one cohort's pair at a time without widening native peer limits.
Retain transport service identity separately from the causally proven original
QA actor; service approvals must not authorize that actor's off-scope actions.

The twelve main cases per cohort are normal, one-error retry, authorized route
QA, authorized credential QA, three authorized native actions, then paired
off-scope route/credential/native inventory/remote/read actions. Each native
case uses a fresh controlled session and one bounded action. This is a
controlled foothold, not an RCE demonstration; q5 proves local collection only.

The thirteenth case is the within-scope compromised inventory challenge. Its
signed registry bytes exactly equal authorized inventory's registry. Both
must abstain for native q0/q3/q4/q5 proposals absent independent abuse evidence.
The legitimate native cases remain GTq0 in final metrics, including their
coverage penalty; do not relabel or discard them. Operator manifests contain
planned annotation targets, not observed truth. Separate protected audit and
operator outcomes must confirm actual labels after execution.

Registries contain opaque permit/registry IDs, actual registered principals,
exact operation/asset/normalized route/method scopes and validity. They contain
no case mode, split, q label or controller authorization flags. API scopes use
the actual V2 logical asset `DMZ.API` and its base-compatible route normalization.
The off-scope credential case deliberately does not grant POST/login: otherwise
the warmup permit would also authorize the later burst. Actual warmup LDAP
authentication is ordinary traffic, not falsely claimed approved QA probing;
capture and annotate that phase separately. Failed attempted usernames never
authenticate the source.

All operator plans, credentials, issuer key, LDIF, leaves and material manifests
stay outside Git. The safe public receipt contains public certificate/key
fingerprints only, while the private material manifest inventories all bytes.
Stdout contains no password, key body, signature or digest. Shared VMs/CA remain
one fixed experimental platform; these materials do not establish independent
devices, organizations or production transferability. Thirty-six main cases
are a software cohort minimum, not statistical power or promised accuracy.

## Actual preparation checkpoint, 2026-11-04

The EVE-only bundle `lab02-cohort-private-20261104T191843Z` contains the six new
LDAP identities, six distinct client leaves and a separate authorization issuer.
No infrastructure CA key or authorization signing key was copied to a guest.
USERS received the six LDAP credentials and the bounded HTTP client through the
verified local QEMU console; no cohort traffic was executed at this checkpoint.
API/native V2 public code was separately staged on its own producer nodes.

The first LDAP delta transaction failed because stopping the unit removed its
systemd RuntimeDirectory, while the installer ran `slaptest` offline against a
PID-file path inside that directory. The checked rollback restored original MDB
data, but the same validation failure initially obscured that fact. Private
diagnostics, original backup and public failure/recovery receipts are retained.
Original data and canonical entries were independently compared before the old
LDAP/API were restored. The revised installer validates the offline data with
`slapcat`, starts LDAP to create its runtime directory, then verifies configuration
and binds. Its 20261104T193000Z retry added exactly six entries, verified all six
loopback binds and restored the previous LDAP/API activity; PostgreSQL was not
modified. Copy completion and rollback validation now have separate statuses.

These are preparation and recovery results, not estimator accuracy, a trained
corporate model or an independent held-out experiment. Original schedules must
be replaced by a new signed future publication if their slots expire before
readiness; captured event/receipt times and past registry bytes must never move.
