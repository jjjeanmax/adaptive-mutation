# Offline validation of a defensive phase observer

Keep one organization per registration, local archive and evaluation. Local job
and session IDs can repeat elsewhere. For live diagnostic inputs, use one
`task_organization.OrganizationObserver` per trusted organization and clock.
Bind the enrollment and transport independently before accepting event bytes.
Do not derive the transport organization from the event or discard the enclosing
organization ID when joining results. The [scope checks](workflow_phase_review/COHORT_VALIDATION.md)
detect disagreement, not a common error upstream. Run
`python -B -S -m unittest workflow_phase_review.test_task_organization` in the extracted kit.

For concurrent tasks on one clock, use the [shared observer](workflow_phase_review/COHORT_VALIDATION.md)
to check other tasks at decision time. A single-task replay cannot see its peers.
The [archive and receipt checks](workflow_phase_review/OPERATION_VALIDATION.md)
have different cutoffs. Pin the method before collecting results. Only declare
a client snapshot complete if it covers all calls through its timestamp.

For /10 and the shared observer, first verify that the same service call ID
is carried across client, service, returned fields, downstream use and store
audit, and is unique within entity, session and epoch. Preserve that scope
when pseudonymising. Task-local counters or IDs created by appending task
names cannot establish independent calls. If this prerequisite is unknown,
do not certify the cohort. Competing owners of one ID invalidate /10 scoring.

For the optional consistency check against separate requester and receiver
records see [Original scope](workflow_phase_review/INTAKE.md). Report it separately.

If the execution identifiers are assigned only after dispatch, the separate
[prior destination check](workflow_phase_review/INSTRUCTION.md) uses the task,
one-time root, ticket and intended destination. It requires a later observation
by the receiver. This profile cannot attest permission for a particular action.
Run `python -B -S -m unittest workflow_phase_review.test_task_instruction`.

When a separate beneficiary maintains attempt-specific reservation lines,
pre-enroll the [receiver commitment check](workflow_phase_review/COMMITMENT.md).
Test with `python -B -S -m unittest workflow_phase_review.test_task_commitment`.
This is a diagnostic comparison. Keep the original /10 scores separate.

For a versioned dispatch, receipt and fresh receiver read, see the optional
[acceptance check](workflow_phase_review/ACCEPTANCE.md). An agreement cannot
establish intent. Test with `python -B -S -m unittest workflow_phase_review.test_task_acceptance workflow_phase_review.test_task_accepted_scope`.
For one local Python 3.11+ asyncio pool with one task per invocation, the separate
[task identity check](workflow_phase_review/POOL_ASYNC.md) expires stale pairs.
Run `python -B -S -m unittest workflow_phase_review.test_task_pool_async`.

For conclusions about autonomous incidents, run the separate
[blind task-interval check](workflow_phase_review/AUTONOMY_REVIEW.md)
on top of profile /10. This requires evidence from a distinct origin and
an externally sealed review. A passing phase score alone is insufficient.

For new /10 assessments, require exact ordinary controls for each represented
incident and file phase at both scheduled ticks and first operation ticks.
Check the full returned-field and use pattern. A different incident's surplus
of controls with other fields cannot offset a false alarm in this subset.
Run `python -B -S -m unittest workflow_phase_review.test_incident_use` before
opening reference data. Preserve any previous verdict under its pinned method
revision. Report rescoring on this revision separately.

Check the full roster as well as the score on labelled instants. Missing
reference intervals must stay explicit. To establish whether the consumer
actually used an estimate in time, register the two additional sources in
the [application protocol](workflow_phase_review/APPLICATION_REVIEW.md)
before freezing predictions. Use the independent operation lifetime and
consumer records after the blind evaluation. Delivery alone establishes
no application time. This audit measures the use of an estimate only.
The outcome of a defensive action needs separate evidence.

The registered scorer replays TaskPhaseObserver. Its tests and reports do
not validate the live receiver or permission experiments. Profile /10 must
require primary attribution records and disjoint source identities just as
profile /9 does. Re-check earlier /10 reports on the fixed revision as a
separate analysis. Do not silently substitute revisions in a frozen trial.
Run `python -B -S -m unittest workflow_phase_review.test_operation_origins workflow_phase_review.test_receipt_ledger`
to check primary records and conflicts between tasks before issue and receipt.
A peer's conflicting ledger entry can invalidate delivery even when that
task has not yet reached its own decision tick.

The optional [serving-process check](workflow_phase_review/COMMAND.md) verifies that an independent
service observation agrees with the exact command, execution and transaction.
It can veto a singleton. It does not create an incident label or authorize an action.
Keep this diagnostic separate from registered validation profiles.

The optional [sender check](workflow_phase_review/task_sender.py) compares the
recorded sender of a read and its use in one local execution cohort. It needs a
trusted mapping from unique process instances to tasks and two receipts per
transaction on one receiver clock. Only receipts strictly before the tick count.
The [examples](workflow_phase_review/test_task_sender.py) include a wrong mapping.
Even an exact sender match cannot validate that mapping, establish a purpose or
turn a missing observation into an attack. Report this check separately.

This package is for a data custodian and an independent reviewer. It does not collect production logs or translate a vendor's alert CSV automatically. Keep raw records, pseudonym mappings, labels, timestamps and detailed reports in the organisation. There is no network upload. The software observes decisions without taking action. Consult the local privacy and security teams before disclosing even small aggregate counts.

For parallel tasks with one receiver clock and unique execution instances, run the
[shared-prefix diagnostic](workflow_phase_review/COHORT_VALIDATION.md) before interpreting
single-task output. Its decision stream is separate from the sealed scoring profiles.
For orders with an independent grant chain and a separate resource-use record,
the [delegation diagnostic](workflow_phase_review/DELEGATION.md) checks whether
an ordinary task actually stayed within the approved use.

For a passive check of evidence changes during delivery, see
[Handoff](workflow_phase_review/HANDOFF.md). Keep this diagnostic separate
from the primary receipt audit and the blinded task scores.

## Check the installation

[Shared service calls](workflow_phase_review/POOL.md) describes the optional
call identity check. A change of destination cannot prove incident membership.
The exercise mode is excluded from external phase validation.

Obtain the archive SHA-256 through a trusted channel, verify it before extracting, and compare METHOD.txt with the agreed Git commit. Internal SHA256SUMS detects damaged files but cannot establish who provided them. Use a separate working directory with Python 3.11 or later. Run the following in the extracted directory.

```sh
python -B -S -m unittest workflow_phase_review.test_task_lineage workflow_phase_review.test_attribution_origins workflow_phase_review.test_lineage_receipt
python -B -S -m unittest workflow_phase_review.test_incident_requirements workflow_phase_review.test_incident_gate workflow_phase_review.test_lineage_progress
python -B -S -m unittest workflow_phase_review.test_operation_gate workflow_phase_review.test_service_prefix workflow_phase_review.test_operation_validation workflow_phase_review.test_operation_continuity
python -B -S -m unittest workflow_phase_review.test_service_map
python -B -S -m unittest workflow_phase_review.test_task_cohort workflow_phase_review.test_task_delegation workflow_phase_review.test_task_command workflow_phase_review.test_task_sender
python -B -S -m workflow_phase_review.holder_report --help
```

These tests contain invented observations and labels. They exercise the format and the implementation only. The example in test_secondary_flow.py shows the observation fields and a small artificial archive. Never use its times, identity, roles or digests as observations of an incident.

## Check feasibility before enrolling anyone

For a new study, read OPERATION_VALIDATION.md and INCIDENT_VALIDATION.md first. Profile /10 keeps the per-tick, per-incident and matched routine checks of /9. It also scores the first scheduled labelled tick of each operation version and phase. A repeated observation cannot provide a second matched control operation. Keep every original registration, including late arrivals. An observed contradiction before receipt prevents a positive verdict. The absence of such a contradiction does not verify execution at use time. Register the profile, method revision and original receiver timing in advance. Use the original revision for each previously registered study.

* Use at least two separately confirmed production incidents with independent evidence of autonomous execution, and separate ordinary control periods. Count an incident once across all of its sessions. An alert is insufficient. Preserve concurrent task identities, actor, session, epoch, versioned resource and clock binding. A human reviewer must establish the provenance of each source.
* Independent reviewers establish task affiliation and phase intervals, including changes. Keep these records inaccessible to the observer until predictions and receiver logs are sealed. Online evidence of purpose must already exist before the decision. Lack of a routine order cannot establish an incident.
* q0 means routine activity, q1 external assessment, q2 attempted access, q3 post-access discovery, q4 activity across zones and q5 collection of the target object. Compare q3 and q5 with routine reads of the same version of a file at the same progress, including the same downstream use. The current service contract requires three parts, observable returned fields and outcomes. If these channels are unavailable, record the gap. Do not invent parts or copy the final label into an input.
* In addition to ordinary service and queue observations, register task_return_fields and task_secondary_results as separate channels. A field return carries id, part, returned_ns, key_digest and body_digest. Its use carries id, part, used_ns, query_digest, matches, stored_digest and object_id. A successful lookup has a matching key and nonempty matches. Storage has a matching body and object ID. Unused fields are null. Capture the full sequence so far and the actual arrival times. Do not disclose raw hashes of low-entropy values.
* Start with LINEAGE_VALIDATION.md, JOINT_VALIDATION.md and PRIMARY_RECORDS.md. Profile Lab02-prospective-external-phase-test/8 requires two independently observed links to an isolated execution, the pre-existing order and incident registers, and a separate store observer. An approved ticket by itself proves neither actual purpose nor benign intent. A shared invocation or ambiguous provenance cannot authorize a singleton decision. Profile /7 remains a comparison with a different input contract. Fix the profile before observing outcomes. Never pool these results. References to EVE-NG trials are outside this kit.

## Run locally

1. Register external_plan.json with method_commit from METHOD.txt. Pin roster_sha256, policy_sha256 and registration_sha256 before observing the cohort. Set min_timely_singleton_fraction to [4,5] and max_truth_exclusion_fraction to [1,20] for each phase. Predefine the receiver deadline, min_confirmed_transition_fraction and max_transition_delay_ns for the service. Arrange independent custody of the plan and all seals. Do not change criteria or discard failed runs after unblinding.
2. The local adapter must emit registered observations on standard input. For each task run task_stream with a pinned /2 configuration and --capture-inputs. Route its live output to task_receiver on the agreed clock. Each output folder must be new. Seal the observed inputs, predictions and receipt times before viewing labels. Replaying a historical log today cannot recover the original delivery latency. Consult the commands below for parameters.
3. Link captures through blind_capture and seal the combined files. After unblinding, prepare the independent review, cohort attestation, manifest and primary_records.json. Retain the full external_gate output locally for per-incident errors, paired controls and missing conditions. Inspect the per-incident outcomes before interpreting pooled rates.
4. For the limited summary replace the capitalised tokens below with the archive directory, full commit and the six independently recorded lower-case SHA-256 seals. The order corresponds to external_plan.json, manifest.json, cohort_attestation.json, predictions.jsonl, receiver.json and primary_records.json. A malformed submission yields not_evaluable and exit code 2. A valid summary can still report insufficient evidence or failed endpoints. A successful software run is never proof of data independence or protection effectiveness.

```sh
python -B -S -m workflow_phase_review.task_stream --help
python -B -S -m workflow_phase_review.task_receiver --help
python -B -S -m workflow_phase_review.blind_capture --help
python -B -S -m workflow_phase_review.external_gate --help
python -B -S -m workflow_phase_review.holder_report ARCHIVE --method REVISION --plan-sha256 PLAN --manifest-sha256 MANIFEST --attestation-sha256 OWNER --predictions-sha256 PREDICTIONS --receiver-sha256 RECEIVER --primary-records-sha256 PRIMARY
```
