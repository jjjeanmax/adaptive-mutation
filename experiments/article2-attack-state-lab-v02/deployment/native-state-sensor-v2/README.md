# Native authorization observations v2 — public source staged, not activated

This is a new source/replay protocol. Reviewed public code is now staged on DMZ
and INTERNAL; see the [source-only receipt](validation/native-v2-public-source-stage-20261104T192528Z.json).
No issuer, credential, service, configuration, capture or traffic has been created
or changed on a live node by this staging step. Its unit remains only in a
root-private review folder, not installed in systemd.
Existing v1 source, eight-fact pilot, raw clocks/receipts and failed traces remain
unchanged and reproducible. New helper names are unique to v2.

The data plane still has exactly four operations: `open_session`, `inventory`,
fixed DMZ→INTERNAL `remote_inventory`, and fixed ≤4KiB `read_fixture`. It reuses
the pinned reviewed v1 bounded service worker (service SHA d8c1…, contract b6ff…)
and its existing TLS server/CA files, under a separately reviewed v2 launcher/unit.
There is no command/argument/path/target expansion and no new CA.

`native_v2_producer.ContextEmitter` obtains the identity only from the reviewed
worker's successful actual mTLS DER peer fingerprint and server-minted session.
Every action calls shared `authz_context.assess_context`; client flags, HTTP
headers, attempted names and controller identifiers are not accepted. Registry
files are root-protected and Ed25519 signed by a separately pinned context issuer.
The context issuer private key stays on EVE and is never the infrastructure CA key.

The producer's serialized assessment is diagnostic evidence, **not** a trusted
typed assessment. `native_v2_context.read_source` verifies independently acquired
registry/public-key bytes, custody before/after, signature/pins, actual auth peer,
session/process, action/asset/raw server time, every kernel/Journal outcome, and
recomputes the full assessment. A mismatch refuses preparation before features.

## Source-only rollout contract

1. Use the separately reviewed `corporate-cohort/provision_materials.py` output.
   Stage **one active QA/DMZ-service cohort pair** initially. Registry bytes for
   authorized and indistinguishable compromised twins remain identical. Do not
   generate or copy an issuer private key, CA private key or other-role TLS keys
   to a producer.
2. Root-stage this package at `/opt/lab02/native-state-sensor-v2`, plus the exact
   shared `authz_context.py` release. Keep reviewed v1 helper source present at
   `/opt/lab02/native-state-sensor`; its source pins are checked before delegation.
   Stage root-owned code0644, directories0755, no group/other writes.
3. New root-owned `/etc/lab02-native-context-v2` is root:lab02data0750. It holds
   `enrollment.json`, `native-transport.json`, `signed-registry.json`, `issuer.pub`
   and only this DMZ service's selected TLS client pair under `tls/`. Config/key
   files are root:lab02data0640; public certs may0644 inside protected directories.
   Native transport JSON uses the existing v1 transport schema/root server paths,
   new actual QA/service peer pins and dedicated UID62020. It does not overwrite
   old `/etc/lab02-native/config.json` or old role/installation manifests.
4. Context enrollment exact schema is:

```json
{
  "schema_version": 2,
  "asset_id": "DMZ",
  "issuer_id": "the-reviewed-context-issuer",
  "public_key_sha256": "64-hex-independent-public-key-pin",
  "registry_path": "/etc/lab02-native-context-v2/signed-registry.json",
  "public_key_path": "/etc/lab02-native-context-v2/issuer.pub",
  "outgoing_credentials": [{
    "peer_certificate_sha256": "actual-QA-peer-DER-SHA256",
    "certificate_sha256": "actual-own-DMZ-service-DER-SHA256",
    "certificate_path": "/etc/lab02-native-context-v2/tls/active.crt",
    "private_key_path": "/etc/lab02-native-context-v2/tls/active.key"
  }]
}
```

   INTERNAL has `asset_id: INTERNAL` and an empty outgoing list. The mapping is
   root policy keyed by actual incoming TLS peer, never an actor-supplied cohort
   flag. Only one mapped own-role credential is selected per worker. Paths and
   issuer/scope/publication metadata stay outside learner features.
5. After separate root review, stage `lab02-data-agent-v2.service`, verify unit and
   unchanged boundary/audit62020 policy, then explicitly switch from the v1 unit.
   The units conflict and are ordered; v2 uses the same data IP9443 and no new
   route/firewall opening. Do not enable, restart business services, rotate CA,
   reboot, or start v2 before approval. Recheck disabled unit/PID/UID/cgroup,
   actual source hashes, boundary, business PIDs and certificate public pins.
6. Independent privileged capture is `collector.py --output <new-private-root>
   --seconds 14`. It verifies signed publication and root custody before capture,
   prints `native_authorization_capture_ready_v2`, captures actual v2 Journal and
   audit, and requires unchanged protected publication afterwards. Start stimulus
   only after BOTH producers report ready. Root operator keeps the existing
   prestarted measured clock-query loop and common reference cohort origin;
   do not expand the250ms clock budget or retime events.
7. Capture output is exactly seven files: `capture.json`, `journal.jsonl`,
   `audit.log`, `native-enrollment.json`, `signed-registry.json`, `issuer.pub`,
   `context-enrollment.json`. Independently validate root ownership/hashes before
   in-memory acquisition to F:. Preserve real first metadata, per-file and first
   complete acquisition epochs/QPC durations for ALL seven artifacts.

The v2 receipt has the same interval/per-file fields as v1, with schema2,
`receipt_kind: first_complete_operator_raw_authorization_acquisition_v2`, exact
seven-file inventory and `raw_manifest_sha256` of `capture.json`. It is a measured
complete snapshot receipt, not continuous sensor delivery or detection latency.

## Remote original-actor identity

INTERNAL logs its **actual** DMZ service TLS identity; it never accepts an original
QA identity from a header/body. Offline propagation requires the entire actual
DMZ authentication→same worker/session execution→successful kernel connection→
exact target authentication/session chain, including actual selected service
certificate, CID/authSID and native target process proof. The DMZ source proof
must already have been received by the target's FIRST receipt watermark.

When that independent join exists, `trusted_proxy` binding groups the actual QA
principal with the original DMZ authentication issuer/server session and raw auth
Journal reference. Target native session/boot/process and actual DMZ-service
transport assessment remain unchanged and separate in provenance. Authorization
is recomputed for the QA identity at the actual operation asset: DMZ for outgoing
`remote_inventory`, INTERNAL for target `open_session`/`inventory`. Missing,
ambiguous, conflicting or future actor proof yields typed unavailable original
actor context; privileged service approval cannot fill it. No future backfill.

## Preparation and teacher replay API

`prepare_windows.KIND` is `measured_native_authorization_snapshot_first_receipts_v2`.

`prepare(index_path,index_sha256,output,window_seconds=1.,run_start_epoch=None)`
returns the standard reservation dictionary (`manifest_sha256`, `windows_sha256`,
`payload_artifacts`, event/window counts). The schema2 input index has exact keys
`schema_version,kind,profile,profile_sha256,run_start_epoch,sources`; kind is
`independently_pinned_native_authorization_inputs_v2`. Each source has exact
`capture,capture_sha256,clock,clock_sha256,receipt,receipt_sha256` absolute inputs.
The optional common origin must equal the independently reserved index origin.

The schema2 prepared payload is self-contained: original seven artifacts,
clocks and acquisition receipts per source, profile, derived canonical facts,
collector manifest, context enrichment/provenance and windows. Every byte is
reserved in `files_sha256`; extra/edited files refuse.

`load_prepared(root,manifest_sha256,expected_inventory=None,
expected_windows_sha256=None)` returns `(windows,profile,native_snapshot,
manifest,ContextAdmission)`. It independently replays all source evidence and
compares every derived artifact before native admission and the shared
`verified_context_admission` factory. Runtime uses `.assessments_by_event`; JSON
booleans or serialized assessments are never accepted as that typed object.

Approved legitimate/compromised native twins remain observationally ambiguous:
the common guard abstains symmetrically for q0/q3/q4/q5. Verified current
outside-scope anchors can proceed to the existing independent native audit gate.
Local read proves collection only, never completed exfiltration. This source
protocol does not claim classifier accuracy or production-corporate portability.

## Offline verification

`python -m unittest discover -s tests -p test_native_context_v2.py -v` exercises
real temporary Ed25519 fixture signatures, full eight-fact prepare/teacher/runtime
admission, service-vs-actor separation, first-receipt future rejection, missing
chain, producer/context/signature tampering and the approved-twin symmetry guard.
No fixture contacts a guest, CA, production signer, service or traffic generator.

## Closed config/unit installation contract

`install_context.py` is a separately reviewed root helper, not another runtime
module. Invoke with `python3 -I -B` after explicitly inserting the staged runtime
directory in `sys.path`. PLAN is default; `--apply` creates only the new context
tree, installs the new v2 unit, verifies it and reloads systemd. It never starts,
stops, restarts or enables a service, or changes audit/network policy. Preserve
the returned public plan and apply receipts outside private role material.

The stdin JSON has exactly `schema_version:2`, `asset_id:DMZ|INTERNAL`,
`source_stage`, `source_manifest_sha256`, `issuer_id`, `public_key_sha256`,
`registry_file_sha256`, `qa_certificate_sha256`, `service_certificate_sha256`,
and base64 fields `qa_certificate_base64`, `service_certificate_base64`,
`service_private_key_base64`, `signed_registry_base64`,
`issuer_public_key_base64`. The source manifest pin comes from the actual prior
source-stage receipt. QA/service certificate pins are actual DER SHA256 values.
`service_private_key_base64` is mandatory only for DMZ's own service identity and
must be JSON null on INTERNAL. No QA, CA or issuer private key field is accepted.
The initial release explicitly binds `qa_tr` / `dmz_svc_tr`; another cohort
requires a separately reviewed release, not an arbitrary account parameter.

Both PLAN and APPLY validate the signed registry, existing public CA,
sslclient certificate chains, DMZ key pairing, protected account/paths, exact
staged source inventory, the old transport, audit loss and unchanged business
service/boundary identity. The new transport differs from v1 only in one pinned
allowed peer: USERS/QA on DMZ, DMZ/service on INTERNAL. Existing server/CA paths
remain the same. DMZ's one outgoing mapping selects `tls/active.crt` and
`tls/active.key` under the new root:data 0750 context directory; files are 0640.
Old config/source/credentials are retained. Any partial install fails closed;
the helper refuses reuse/overwrite of the new destinations.

An independently captured idle sibling may have zero-byte `journal.jsonl`
and `audit.log`; these remain explicitly SHA-pinned original artifacts in the
prepared payload. Other inputs must be nonempty. No event or empty window is
fabricated for that asset. An entirely empty episode is refused before publish.
This offline reader correction does not replace the earlier guest source-stage
manifest or change live capture/service bytes.
