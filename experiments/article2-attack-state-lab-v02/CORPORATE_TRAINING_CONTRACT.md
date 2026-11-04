# Measured corporate state training

`corporate_train.py` provides a separate, functional state-only training path for
P1/P2/P3. It does not call the synthetic trainer, scenario generator, context
augmentation or old ATT&CK classifier. It never starts traffic, deploys a model,
changes a threshold in a frozen bundle or writes into published results.
The accompanying tests use temporary artificial unit fixtures only.

The current measured pilots are insufficient: the original seven-event batch
is not first-receipt training input, and the eight-event polling pilot contains
normal activity on one topology, without an independently annotated q0–q5
cohort. Neither provides disjoint train/validation/test campaigns and identities.
Do not invent missing attacks, labels or calibration results to make fitting run.

## Commands and inputs

Keep actual cohorts, labels, evidence and outputs outside Git. Every input is a
canonical absolute single-link regular file without reparse/symlink ancestors.
Pins mean SHA256 of the **original bytes**, not publication text normalization.
The trusted operator retains these pins independently of the supplied files.

```powershell
python corporate_train.py audit --cohort-index F:/Recherche/cohort/index.json --cohort-sha256 ACTUAL_SHA
python corporate_train.py fit --cohort-index F:/Recherche/cohort/index.json --cohort-sha256 ACTUAL_SHA --output F:/Recherche/cohort/candidate-01
python corporate_train.py score-test --cohort-index F:/Recherche/cohort/index.json --cohort-sha256 ACTUAL_SHA --bundle F:/Recherche/cohort/candidate-01/models.joblib --bundle-sha256 ACTUAL_MODEL_SHA --training-manifest F:/Recherche/cohort/candidate-01/training-manifest.json --training-manifest-sha256 ACTUAL_MANIFEST_SHA --output F:/Recherche/cohort/heldout-01
```

`audit` checks only the independently pinned cohort index and leakage groups. It
opens no observation/annotation bodies and does not certify data readiness.
`fit` opens only train/validation files. Even test file existence is not needed
at this stage. The separate `score-test` must use the identical pinned index,
model and training manifest. Joblib inputs must be the trusted operator's own
artifact, as in the existing runtime.

The exact cohort-index fields are:

```json
{
  "schema_version": 1,
  "kind": "measured_corporate_state_cohort",
  "annotation_authority": "independent_operator_and_protected_audit",
  "state_definitions": "lab02-q0-q5-v09",
  "decision_policy": {
    "max_validation_fpr": 0.05,
    "max_selective_risk": 0.1,
    "min_coverage": 0.7,
    "min_sources": 1
  },
  "entries": [
    {
      "capture_id": "operator-run-identifier",
      "partition": "train",
      "prepared_manifest": "F:/Recherche/cohort/run01/manifest.json",
      "prepared_manifest_sha256": "ACTUAL_SHA",
      "windows": "F:/Recherche/cohort/run01/windows.jsonl",
      "windows_sha256": "ACTUAL_SHA",
      "labels": "F:/Recherche/cohort/labels/run01.json",
      "labels_sha256": "ACTUAL_SHA",
      "groups": {
        "capture": ["ACTUAL_UNDERLYING_CAPTURE_MANIFEST_SHA"],
        "session": ["operator-confirmed-continuous-session-group"],
        "identity": ["independently-confirmed-identity-group"],
        "campaign": ["complete-campaign-group"]
      }
    }
  ]
}
```

This abbreviated example needs entries in all three partitions and real 64-hex
pins. The displayed decision budgets are examples to predeclare before test,
not measured corporate recommendations. A group must contain the entire
continuous capture/session, confirmed identity and campaign, including variants.
Union-connected groups cannot cross partitions. Repeated prepared artifacts,
stable event IDs or observed entities also cannot cross splits. The capture
group list must include every raw capture digest in the prepared manifest.
Identity/campaign metadata is externally trusted split control, never inferred
from a shared IP or added to model features. Where identity independence cannot
be established, retain a conservative common group or collect new known groups;
do not rename one identity per capture to fabricate independence.

HTTP/IAM prepared inputs use `prepare_measured_stream.py`'s existing
`measured_polling_first_receipts_not_continuous_sensor_delivery` manifest and
checksummed sibling `windows.jsonl`. They must preserve first receipt, exclude
baseline repeats and avoid future enrichment. The trainer checks that manifest,
counts, clean window schema, clocks, receipt buckets and stable IDs. Its custody
root is the independently pinned operator index; this does not reauthenticate
the collector or prove the semantic truth of a maliciously fabricated capture.
The collector's original receipts/raw snapshots must remain independently
available for review.

The separate [native preparation contract](deployment/native-state-sensor/PREPARE_WINDOWS.md)
defines `measured_native_snapshot_first_receipts_not_continuous_sensor_delivery`.
It carries a self-contained pinned profile, collector, unchanged fact files,
raw-acquisition receipts and first-receipt windows. Native entries must include
`payload_artifacts`, the exact full filename→SHA256 map returned by preparation
and matching `manifest.files_sha256` (excluding the separately pinned manifest
itself). The index validates every sibling filename/digest without opening test
files. The trainer reopens the admitted snapshot and repeats native admission
before normalization/features; an `admitted:true` flag is not accepted as proof.

## Separate state annotations

Each entry has its own independently pinned label file:

```json
{
  "schema_version": 1,
  "kind": "independent_window_state_labels",
  "windows_sha256": "ACTUAL_WINDOWS_SHA",
  "annotation_sources": {
    "target-result": {
      "kind": "protected_target_audit",
      "path": "F:/Recherche/cohort/evidence/actual-result.jsonl",
      "sha256": "ACTUAL_EVIDENCE_SHA"
    }
  },
  "labels": [
    {
      "family_id": "EXACT_OBSERVED_ENTITY",
      "window_index": 1,
      "state_label": null,
      "evidence_refs": ["target-result"]
    }
  ]
}
```

Annotation evidence cannot reference any cohort's reserved prepared manifest,
windows or label file, including test. Both a reserved path and a reserved digest
(even under another copied path) are rejected **before opening that evidence**.
During fit, all reserved test payload/GT parent directories are also excluded
from annotation evidence, including unlisted files under those roots. Native
`payload_artifacts` reserves every extra file digest before any test manifest
is opened. Keep independent training evidence outside those test roots.
This reservation uses only the independent index metadata, so it cannot turn
annotation verification into a back door for reading test GT during fit.

The other accepted evidence kind is `operator_action_result`. Planned scenario
names and model predictions are not target outcomes. Preserve the independent
operator/protected audit and predeclare the rule assigning q to a window.
Use the existing q0–q5 definitions; q3/q4 require actual protected execution or
remote-session results, not operator management SSH. Ambiguous/mixed intervals
receive `null`. Every window needs an explicit known/unknown annotation with
evidence references. Hash and join checks establish referential integrity;
review of label correctness and independence remains an annotation task.

Windows are vectorized **before** this label join. Known GT/campaign fields are
rejected recursively in observations. Unknown state labels remain counted and
are excluded from supervised targets, never relabeled q0. Their real observation
prefix remains available to causal feature extraction. Labels, identity/campaign
group names and evidence bodies are absent from the model bundle.

## Fitting and artifact contract

Training must contain every q0–q5, at least twelve known windows and five known
benign train windows. These are software minima, **not statistical power**.
Validation needs known benign and attack observations. Collect independently
grouped examples and benign exposure sufficient for the intended intervals and
coverage criteria; row counts from repeated windows do not establish that.

Corporate candidates use the explicit feature schema
`corporate-native-counts-v1` and existing supervised estimator. P1 retains its
old columns. P2 and P3 append these five counts to their respective old tuples;
the benign anomaly base appends the same counts to old `P2_BASE`:

| Feature | Counted normalized source / operation |
| --- | --- |
| `endpoint_execution_context_count` | endpoint / execution_context |
| `endpoint_discovery_action_count` | endpoint / discovery_action |
| `endpoint_remote_connection_count` | endpoint / remote_connection |
| `auth_remote_session_open_count` | auth / remote_session_open |
| `endpoint_collection_read_count` | endpoint / collection_action |

These are observational counts, irrespective of declared success/failure or
`verified` flags. They do not assign q, establish malicious intent or prove a
successful outcome. Collection-action counts do not prove exfiltration. No
scenario, q label, native record ID or operator control ID becomes a feature.
Runtime must admit actual native observations **before** vectorization under
an explicit profile containing `native_outcome_evidence`. Legacy feature tuples
and their numeric X matrices remain unchanged, so old artifacts do not consume
the new dictionary keys.

The existing HTTP/IAM polling kind remains semantically restricted to:
`http/http_request` and `auth/auth_attempt`. That kind cannot carry endpoint or
remote-session operations or claim a native sidecar. The distinct native kind
above is accepted only with its complete independently reserved inventory and
repeated native admission. Do not relabel a native file as the HTTP polling
kind. Counter fixtures and the actual eight-fact preparation pilot do not supply
independent state labels or a six-state training corpus.

The anomaly center/scale is fitted on benign **train** only; its hyperparameters
are fixed. Only validation selects attack and confidence/margin gates using the
declared budgets. Test data cannot fit the scaler, anomaly profile, state models,
prior, transitions or thresholds. Unknown/gapped training pairs do not fabricate
state transitions. P3 inference keeps the existing discrete observed-window
filter, so gap behavior remains an explicit method limitation.

The bundle retains existing `state_models`, `anomaly_model`, transition/prior,
feature-set, attack-threshold and uncertainty keys. It has exactly:

```text
behavior_claims = "unavailable_unlabeled_corporate_cohort"
technique_classifier = None
training_contract = "measured-corporate-state-only-v1"
feature_schema_id = "corporate-native-counts-v1"
```

Missing behavior annotations are not fifteen negative labels. No old synthetic
technique classifier is silently reused. Runtime requires the explicitly
registered corporate schema, native-evidence profile and strict availability
branch: absent techniques are explicitly unavailable. Legacy bundles still
require their existing classifier and legacy schema. All model
classes remain in the existing estimator modules; no training-only class is
needed to unpickle the state artifact.

`training-manifest.json` records input pins, train/validation support, unknowns,
hashed leakage inventories, validation outcomes and source/package versions.
It records that test bodies were not opened. This private provenance stays
separate from the deployable model; deployment is another reviewed step.

## Separate holdout evaluation

Before scoring, verify the full reserved test snapshot and annotation/evidence
pins and reject overlaps with fitted event/entity inventories. Persist all
predictions before joining test states. Unknown test truth remains counted
separately, and metrics use only independently known labels. The report includes
raw six-class and uncertainty-gated 6×7 matrices. It explicitly reports that
enterprise evidence gates were **not** applied by the default scoring command:
this is a state-model candidate evaluation, not the complete deployed corporate
method or a production claim.
Every output directory must be new; partial results are preserved and never
overwritten. Frozen synthetic bundles, reports and article tables are untouched.

`score-test --include-enterprise-gates` additionally requires complete API/native
V2 source capsules for every test episode. It reruns registry signature, actual
authentication/session, first-receipt and native-audit admission before feature
extraction. Full runtime predictions are also saved before the state-label join.
The report includes a separate 6×7 confusion matrix, coverage and binary counts
after all evidence/freshness/authorization gates. Abstentions remain in each
true-state denominator. Historical replay uses each episode's actual final
first-receipt watermark; this is not a measurement of online inference latency.

An approved native action can be observationally identical to misuse of the
same compromised credential within the same scope. Both twins must abstain in
the absence of independently observable abuse. Legitimate native cases retain
their independently annotated q0 labels and count against coverage; they are
not removed or relabeled to improve a metric. An off-scope effect still needs
its state-specific audited prerequisite. Neither a signed ticket nor successful
authentication proves an uncompromised user or benign intent.

V2 input admission is source, not an accuracy result. No new measured cohort or
trained corporate artifact is claimed by these fixture tests and interfaces.

```powershell
python -m unittest discover -s tests -p test_corporate_train.py -v
```
