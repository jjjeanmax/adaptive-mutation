# Independent post-action annotations

`annotate_case.py` never imports a classifier, reads predictions, changes a
feature, or rewrites occurrence/receipt times. It validates one closed operator
action against an independently replayed V2 source capsule. A private case plan
alone cannot establish a label.

The in-process API is:

```python
labels, verification = annotate_case(
    private_case_plan, exact_controller_result, protected_loader_five_tuple,
    phase_receipts=actual_phase_receipts,
    raw_http_rows=complete_pinned_final_requests_prefix,  # HTTP only
    raw_native_sources=independently_read_ObservedSource_objects,  # native oracle
    input_pins=independently_reserved_original_file_digests,
)
```

The five-tuple must come from `corporate_train.load_authorized_observations`.
Typed authorization admission binds it to the exact windows/profile. Serialized
context flags cannot substitute for that admission. The caller supplying an
in-process tuple is responsible for invoking the protected loader; the file
publication API always invokes that loader itself.

For native cases `phase_receipts["action_interval"]` is the actual reference
bracket saved as `stimulus-interval-not-native-evidence.json`, containing
`reference_before_epoch` and `reference_received_epoch`. Inner native-client
timestamps are USERS guest clocks and are not used as reference-clock labels.
Every window first received after actual action completion gets the confirmed
whole-case state. Full-snapshot annotation can therefore label an early source
window q4 even when the online assessor correctly lacked the later target
receipt. The complete-raw oracle can also reassess original-QA authorization
when target receipt preceded DMZ receipt: it independently checks the actual
DMZ peer, selected outgoing leaf, target transport peer and full canonical
connection/process chain, then checks original-QA scopes against each verified
registry. It does not borrow the service principal's permissions. No target
facts or replacement contexts are inserted into any online window/admission.

q3 requires same-worker execution and actual discovery. q4 requires DMZ worker
execution/connection and the exact INTERNAL connection/auth-session/process
chain, target execution and inventory, plus the loader's independently proven
original-actor delegation. q5 requires execution and actual local collection in
that worker. A missing collection fact remains unknown; inventory is never
relabelled collection. These controlled footholds are not real RCE, and local
collection does not demonstrate exfiltration.

Signed scope must permit the initial DMZ session in every native case. The
effect must match approved scope for approved cases and fall outside it for
the corresponding off-scope cases. Approved native cases remain GTq0, including
their expected online abstentions and coverage penalty. Within-scope twin13
remains GTq3 based on the explicitly recorded private controlled-compromise
assumption. Its identical physical inventory cannot independently prove intent;
both twins must still receive symmetric online ambiguity treatment.

For HTTP probes the operator must preserve these actual phase receipts:

```json
{
  "warmup_acquisition": {
    "manifest_sha256": "original on_ready capture digest",
    "reference_received_epoch": 0
  },
  "separation_wait": {
    "reference_received_epoch": 0,
    "after_wait_reference_epoch": 1.2,
    "elapsed_after_capture_return_ns": 1200000000
  }
}
```

The example shows field types only, not usable experiment times. The warmup
receipt must exactly match `controller.authentication_capture` and an actual
capture in the capsule. Its first receipt must remain on every warmup event.
These are the exact fields saved by `run_case_capture.py` in
`warmup-actual-receipt-separation.json`. The measured wait must begin after
acquisition and last at least 1.1 seconds on both reference and QPC clocks.
Probe receipts must follow that wait. The
protected complete HTTP/IAM prefix must match the entire fixed operator
sequence, including successful own-account LDAP authentication, eight exact
probe operations and preservation of the authenticated source through failed
attempts. Probe scope is independently checked. Normal/retry and probe warmup
are GTq0 conditional on this controlled activity; the failed attempted account
never establishes source identity. A window containing both phases is `null`.

`publish_case(entry, plan, controller, phase_receipts=..., output=NEW_DIRECTORY)`
reloads the V2 source, reads the pinned final raw HTTP prefix if applicable,
and writes only outside the Git repository and prepared capsule:

- `verification-receipt.json`: separate verification summary, original raw
  hashes/event references, performed checks, status and explicit GT assumptions.
- `labels.json`: existing schema1 `independent_window_state_labels`, with one
  q0–q5/null annotation per exact observed family/window. Its sole annotation
  evidence is the new receipt with kind `protected_target_audit`.

The receipt contains references rather than copies of raw observations, so
annotation evidence does not alias a reserved train/validation/test payload.
Expected proof failures preserve every observed window with `null` and a safe
reason. A failure before source custody establishes trusted windows writes
`failure.json` and re-raises without inventing an observation inventory. Existing
output directories are never overwritten. CLI inputs require explicit SHA256
pins for entry, plan, controller and phase receipts; no secrets are printed.
