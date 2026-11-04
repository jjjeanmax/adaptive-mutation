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

## One-case capture driver

`run_case_capture.run(publication_root_or_case_plan_path, case_id,
initial_api_v1_stop=False)` runs one of the39 fixed cases from a new EVE future
publication. The operator invokes it within the actual slot using the existing
ephemeral EVE credential. The first API-v1 transition requires explicit True;
later calls retain the default False. Import does not contact or change a host.

The driver reads only one protected case/registry plus the selected original
public certificates and DMZ own service key in memory. It checks the separately
enrolled issuer, frozen source plan and fresh full USERS QEMU identity against
both five-field public staging receipts, then requires `switch_case.success`
before any client operation. Native capture receives one fixed action callback.
HTTP probes capture the actual authenticated warmup prefix, wait at least1.1
real seconds after acquisition, continue the same live Session, and acquire the
final prefix. Normal/retry cases acquire one prefix after the client finishes.

Outputs stay below the existing F: capture/operator-journal parents outside Git.
Control, policy receipts, callback responses, real stimulus intervals, warmup
receipt/separation, raw manifests and first-receipt pins are retained. Failures
retain partial original artifacts and a refusal; they do not create labels,
prepared windows, models, predictions or accuracy. Bootstrap Python needs no
NumPy for this stage. `tests/test_run_case_capture.py` mocks every external
boundary and verifies refusal/ordering, exact one native action, same-session
warmup continuation and preservation of the full process identity.

The same API accepts `/root/lab02-cohort-campaign-UTC` with schema1 public status
`new_future_registry_campaign_published_not_activated`, schedule mode
`ordered_cases_shared_authorization_window`, the exact39-case order, and a
common future `[start_epoch,end_epoch)` of3600seconds. Every case plan must
match that common authorization interval; the outer caller executes cases in
the published order immediately after the preceding capture/proof returns.
Original fixed-minute schedules remain readable with their original times.
Neither form retimes observations or receipts. Campaign fixtures reject a
duplicate, omitted or reordered case, unknown status/mode or stretched window.

## Offline cohort reservation and evaluation limits

`build_cohort_index.py --input-index ABS --input-sha256 SHA --output NEW_ABS`
runs in scientific Python. The pinned input has schema1, kind
`independently_pinned_prepared_case_inventory`, and exactly39
`preparations:[{path,sha256}]` descriptors for `prepare_case` receipts. It writes
the trainer-compatible `cohort-index.json` and a separately pinned
`design-report.json`. Both confirmed and refused annotations remain reserved;
every known q0 and explicit unknown window remains in its corresponding count.
The builder verifies non-test labels against separate audit-verification
receipts, reserves the complete test payload/label/proof inventory, and never
opens test observation, label or proof bodies. It does not fit a model.

The fixed policy is validation FPR<=0.05, selective risk<=0.10,
minimum coverage0.70 and minimum sources1. These are the existing software
defaults, declared before test scoring; the builder has no policy override.
Training requires all6 known states, at least12 known TRAIN windows and at
least5 known benign TRAIN windows. Validation requires known benign and attack
windows. These minima allow software fitting; they establish neither sample
power nor expected accuracy. A13-case split can meet them only if independent
annotation yields those observed windows. If they fail, the index retains the
cases and reports unmet minima without generating or relabeling data.

The design is identity-held-out on one controlled platform with shared
scenarios, schedule and sensors. The rigid schema's campaign group explicitly
denotes `publication_SHA:identity-cohort:split`; the design report retains the
common publication/platform and denies independent real campaigns,
organizations or unseen scenario families. This is not corporate portability
validation. Use `corporate_train.py score-test --include-enterprise-gates` for
the full admitted runtime decisions; default scoring reports the state model
and uncertainty before those gates. Known-truth abstentions remain misses in
the6x7 confusion matrix and attack false-negative denominator. Unknown truth
must be reported separately, with all-observed acceptance/coverage alongside
known-truth state metrics.

The pre-fit [TRAIN episode audit](validation/train-episode-boundary-audit-20261104.json)
independently reloaded the actual13 TRAIN capsules:25 windows,19 families,
no family shared between cases. Aggregated and per-case vectorization produced
identical feature values, so this actual cohort does not transfer feature
history across independent case boundaries. No model, threshold or test body
was used in that audit.
