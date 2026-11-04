# Prepare admitted native first-receipt windows

`prepare_windows.py` is an offline bridge from independently pinned canonical
native conversions to runtime/training observations. It sends no request,
creates no GT, fits no model and changes no source timestamps. The actual
[eight-fact ingress receipt](validation/native-preparation-20261104T182532Z.json)
records one prepared two-asset pilot, not a labeled training/test cohort.

```powershell
python deployment/native-state-sensor/prepare_windows.py --input-index F:/Recherche/private-native/input-index.json --input-index-sha256 ACTUAL_INDEX_SHA --output F:/Recherche/private-native/new-prepared
```

All inputs/output stay outside Git. Copy the reviewed public profile's exact
bytes into the private input directory and retain its source SHA. The input
index is independently pinned and has exactly:

```json
{
  "schema_version": 1,
  "kind": "independently_pinned_native_preparation_inputs",
  "profile": "F:/Recherche/private-native/profile.json",
  "profile_sha256": "ACTUAL_SHA",
  "collectors": [
    {
      "collector": "F:/Recherche/private-native/converted-dmz/collector.json",
      "collector_sha256": "ACTUAL_SHA",
      "conversion": "F:/Recherche/private-native/converted-dmz/conversion.json",
      "conversion_sha256": "ACTUAL_SHA",
      "receipt": "F:/Recherche/private-native/raw-dmz/operator-receipt.json",
      "receipt_sha256": "ACTUAL_SHA"
    }
  ]
}
```

Each collector is one asset's canonical converted facts with the same actual
common reference origin. `provenance.jsonl` is the conversion's pinned sibling.
The original fact-file bytes, collector, conversion, provenance and acquisition
receipt are copied unchanged. Only the merged collector's sibling filenames
change. The profile must explicitly enroll every source/asset/unit; collection
facts additionally require the reviewed local-collection contract. Overlapping
stable records, changed source bytes, mismatched boots/raw-capture digests,
unbound provenance, unknown fields and missing real receipts cause refusal.

Delivery time is the actual
`operator-receipt.reference_received_epoch` with
`receipt_kind=first_complete_operator_raw_acquisition`, linked to the
conversion's original raw-capture SHA. Per-file receipt intervals and all four
raw file pins are checked. Capture end, file mtime, controller response and
conversion execution time never become delivery time. Clock-calibration samples
must already be available at that first receipt. Native occurrence epochs are
already mapped to the common Windows reference by the independently pinned
converter; preparation never maps, clamps or retimes them again.

Session bindings are derived per exact admitted event. Their issuer key hashes
the actual asset, boot, execution unit and process reference; their session is
the native producer's target-issued session ID. This correlates endpoint/auth
facts from the same actual worker/session without merging assets, boots or
processes. Selectors include the exact event and sensor; validity covers only
that observed occurrence. Future bindings cannot rewrite earlier observations.
The scope remains a bounded server/process session, not an autonomous agent or
an authenticated principal. Source Trust identity, QA, whitelist and other
authorization flags remain false/unknown. Native remote connection/logon links
permit the existing q4 gate to join different asset sessions; preparation does
not merge them by IP or assign q4.

`load_native_evidence`, `build_windows`, native projection validation and
`admit_native_windows` run in a private stage before successful output is
created. The output kind is:

```text
measured_native_snapshot_first_receipts_not_continuous_sensor_delivery
```

The self-contained directory contains `profile.json`, `collector.json`, unchanged
native fact and source-provenance files, `windows.jsonl`, and `manifest.json`.
The manifest inventories every payload file except itself. No extra file,
external path, symlink/reparse target or changed digest is accepted. The loader
reconstructs windows from the pinned facts and first receipts and requires exact
equality, then repeats admission. A caller-set verified/admitted flag cannot
replace this work.

The result returns manifest/windows SHA256, counts, and the full
`payload_artifacts` filename→SHA256 map. Put that exact mapping in a native
cohort-index entry, in addition to its prepared-manifest/windows/independent-GT
pins. It must equal the prepared manifest's `files_sha256`. The trainer checks
that reservation and repeats admission before any feature vector is produced.
Test payload roots and every reserved payload digest are excluded from training
annotation evidence before reads, including copied test bodies outside the
test directory. Do not put GT labels inside the prepared directory.

Python interface:

```text
prepare(input_index, input_index_sha256, new_output, window_seconds=1)
load_prepared(directory, manifest_sha256,
              expected_inventory=independent_payload_artifacts,
              expected_windows_sha256=independent_windows_pin)
    -> (windows, profile, NativeEvidenceSnapshot, manifest)
```

These can be supplied to the existing evaluator with the explicit profile and
snapshot. A two-asset capture with two raw acquisition times remains a batch
pilot, not continuous sensor delivery or a transition-latency experiment.
Preparation proves input integrity/admission under the trusted operator pins;
it does not authenticate a malicious collector or prove malicious intent,
successful exfiltration, state accuracy or model calibration. Independent GT and
disjoint complete q0–q5 cohorts are still required for real training/evaluation.

```powershell
python -m unittest discover -s tests -p test_native_prepare_windows.py -v
```
