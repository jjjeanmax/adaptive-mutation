"""Reservation/dependence/fsync boundaries; source mocks are not measurements."""
import copy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import enterprise_cohort_r08b as cohort


def pin(text):return cohort.oracle.sha(text.encode())


def write(path, value):
    raw = cohort.oracle.encoded(value)+b"\n";path.write_bytes(raw);return cohort.oracle.sha(raw)


def fixture(root):
    entries = []
    for part_number, part in enumerate(cohort.PARTITIONS):
        for number in range(30):
            name = part+"-"+str(number);folder = root/name;folder.mkdir();prepared = folder/"prepared";prepared.mkdir();private = folder/"private";private.mkdir()
            evidence_path = private/"outcome.json";evidence_sha = write(evidence_path, {"fixture": name, "actual_outcome": "externally reviewed software fixture"})
            evidence = {"outcome": {"kind": "confirmed_benign_activity", "path": str(evidence_path), "sha256": evidence_sha}}
            timeline_path = private/"timeline.json";timeline_sha = write(timeline_path, {"fixture_timeline": name})
            binding_path = private/"bindings.json";binding_sha = write(binding_path, {"fixture_binding": name})
            labels_path = private/"labels.json";labels_sha = write(labels_path, {"labels": [{"sample_id": name, "state_label": number%6}]})
            family = name+"-source-family";session = name+"-server-session";entity = "entity-r08b-"+name
            payload = {"profile.json": pin("fixed-public-profile"), "windows.jsonl": pin(name+"windows"), "collector.json": pin(name+"collector"), "proof.json": pin(name+"sourceproof")}
            (prepared/"windows.jsonl").write_bytes((name+"windows").encode())
            native = number%6 >= 3
            entry = {"capture_id": name, "partition": part, "prepared_manifest": str(prepared/"manifest.json"), "prepared_manifest_sha256": pin(name+"manifest"),
                "windows": str(prepared/"windows.jsonl"), "windows_sha256": payload["windows.jsonl"], "labels": str(labels_path), "labels_sha256": labels_sha,
                "payload_artifacts": payload, "declared_interval": {"start_epoch": 100+1000*part_number+10*number, "end_epoch": 105+1000*part_number+10*number},
                "annotation_proofs": list(evidence.values()), "label_oracle": {"timeline": {"path": str(timeline_path), "sha256": timeline_sha},
                    "bindings": {"path": str(binding_path), "sha256": binding_sha}, "evidence": evidence, "external_review_id": "fixture-review-"+name},
                "groups": {"capture": [pin(name+"capture")], "identity": ["principal:"+name+"-actor"], "campaign": [name+"-actual-block"],
                    "session": ["family_sha256:"+pin(family), ("native_session:" if native else "api_session:")+session, "public_entity:"+entity]}}
            entries.append(entry)
    document = {"schema_version": 1, "kind": cohort.KIND, "protocol_sha256": cohort.PROTOCOL_SHA256,
        "annotation_authority": "independent_operator_and_protected_audit", "state_definitions": cohort.oracle.ONTOLOGY,
        "shared_platform": {"platform_id": "one-fixed-software-fixture-platform", "claim_scope": "conditional_single_platform",
            "fixed_nuisance": [{"kind": "transport_principal", "token": "principal:fixed-service", "sha256": pin("fixed-public-service-enrollment")},
                               {"kind": "root_ca", "token": "fixed-root-ca", "sha256": pin("fixed-root-ca")},
                               {"kind": "host_software", "token": "fixed-platform-software", "sha256": pin("fixed-platform-software")}],
            "campaign_group_semantics": "Actually separate fixture actors/captures/campaigns; no independent platform claim"}, "entries": entries}
    path = root/"index.json";return path, write(path, document), document


def source_values(entry):
    name = entry["capture_id"];number = int(name.rsplit("-", 1)[1]);native = number%6 >= 3;origin = entry["declared_interval"]["start_epoch"]
    event_id = name+"-actual-event";session = name+"-server-session"
    row = {"family_id": name+"-source-family", "window_index": 0, "clock_domain": "run_relative", "run_start_epoch": origin, "window_seconds": 2.,
        "events": [{"event_id": event_id, "source": "endpoint" if native else "http", "operation": "discovery_action" if native else "http_request",
                    "occurred_s": .5, "received_s": 1., "session_id": session}]}
    actor = SimpleNamespace(available=True, to_dict=lambda: {"principal_id": name+"-actor"})
    public = {"public_entity_id": "entity-r08b-"+name, "server_session_id": session, "target_scope_id": "DMZ"}
    authorization = SimpleNamespace(assessments_by_event={event_id: actor}, provenance={"events": {event_id: {
        "raw_first_receipt_epoch": origin+.9, "actual_transport_assessment": {"principal_id": "fixed-service"}}},
        "public_entity_bindings": {event_id: public}})
    manifest = {"kind": "measured_continuous_native_authorization_r08b" if native else "measured_http_prefix_proof_complete_authorization_r08b",
        "schema_version": 2, "protocol_sha256": cohort.PROTOCOL_SHA256, "files_sha256": entry["payload_artifacts"],
        "ground_truth_used": False, "model_fitted": False, "first_receipt_preserved": True, "proof_complete_availability_preserved": True,
        "future_identity_enrichment_used": False, "window_count": 1, "event_count": 1, "captures": [{"manifest_sha256": entry["groups"]["capture"][0]}]}
    profile = {cohort.oracle.PROFILE_FIELD: {"schema_version": 1, "protocol_sha256": cohort.PROTOCOL_SHA256, "reference_clock_id": "fixture-clock"}}
    return [row], profile, SimpleNamespace(snapshot_hash=pin(name+"native")) if native else None, manifest, authorization


def fake_admit(rows, profile, authorization, native):return SimpleNamespace(rows=rows, profile=profile, authorization=authorization)
def fake_views(batch):return [{"sample_id": batch.rows[0]["events"][0]["event_id"].removesuffix("-actual-event")}]
def public_binding(authorization, identifier):return authorization.provenance["public_entity_bindings"][identifier]


class CohortBoundaryTests(unittest.TestCase):
    def source_patches(self, loader=source_values):
        from contextlib import ExitStack
        stack = ExitStack();stack.enter_context(patch.object(cohort.ingress, "load_authorized_observations", side_effect=loader))
        stack.enter_context(patch.object(cohort.ingress, "get_public_entity_binding", side_effect=public_binding))
        stack.enter_context(patch.object(cohort, "admit_inputs", side_effect=fake_admit));stack.enter_context(patch.object(cohort, "_entity_views", side_effect=fake_views))
        return stack

    def test_metadata_only_reserves_all_test_bodies_and_refuses_fit_before_reads(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);path, digest, document = fixture(root)
            for entry in document["entries"]:
                if entry["partition"] == "test":Path(entry["labels"]).unlink()
            document["entries"][-1]["label_oracle"]["session_roles"] = {"path": str(root/"unopened-test-full-session-roster.json"), "sha256": pin("reserved-full-session-roster")}
            digest = write(path, document)
            original = cohort.protected._read
            def index_only(candidate, *args, **kwargs):
                self.assertEqual(Path(candidate), path);return original(candidate, *args, **kwargs)
            with patch.object(cohort.protected, "_read", side_effect=index_only):
                index = cohort.load_index(path, digest)
                with self.assertRaisesRegex(ValueError, "cannot be opened for fitting"):cohort.load_partition(index, "test", for_fit=True)
                with self.assertRaisesRegex(ValueError, "prediction seal"):cohort.load_partition(index, "test", labels=True)
            self.assertEqual(index.audit["group_components"], {part: 30 for part in cohort.PARTITIONS})
            self.assertFalse(index.audit["test_bodies_opened"])
            roles = {item["role"] for item in index.audit["artifact_reservations"] if item["partition"] == "test"}
            self.assertIn("oracle:timeline", roles);self.assertIn("oracle:bindings", roles);self.assertIn("labels", roles)
            self.assertIn("oracle:session_roles", roles)

    def test_renamed_campaigns_do_not_hide_shared_actor_session_or_private_oracle(self):
        for mode in ("actor", "session", "oracle", "chronology"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory);path, _, document = fixture(root);a, b = document["entries"][:2]
                if mode == "actor":b["groups"]["identity"] = a["groups"]["identity"][:]
                elif mode == "session":b["groups"]["session"].append(a["groups"]["session"][1])
                elif mode == "oracle":b["label_oracle"]["timeline"]["sha256"] = a["label_oracle"]["timeline"]["sha256"]
                else:document["entries"][30]["declared_interval"]["start_epoch"] = 101
                with self.assertRaises(ValueError):cohort.load_index(path, write(path, document))

    def test_actual_origin_actor_cannot_be_declared_fixed_service_nuisance(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);path, digest, _ = fixture(root);index = cohort.load_index(path, digest)
            def wrong_actor(entry):
                rows, profile, native, manifest, auth = source_values(entry)
                auth.assessments_by_event = {rows[0]["events"][0]["event_id"]: SimpleNamespace(available=True, to_dict=lambda: {"principal_id": "fixed-service"})}
                return rows, profile, native, manifest, auth
            with self.source_patches(wrong_actor), self.assertRaisesRegex(ValueError, "original actor"):cohort.load_partition(index, "train")

    def test_public_trajectory_cannot_silently_reset_at_a_new_capsule(self):
        row = {"run_start_epoch": 100., "events": [{"event_id": "first"}, {"event_id": "second"}]}
        profile = {cohort.oracle.PROFILE_FIELD: {"reference_clock_id": "actual-reference"}}
        public = {"public_entity_id": "actual-public-entity", "server_session_id": "actual-session", "target_scope_id": "DMZ"}
        owners = {};authorization = SimpleNamespace(provenance={"public_entity_bindings": {identifier: public for identifier in ("first", "second")}})
        cohort._claim_public_trajectories(owners, [row], profile, authorization, "whole-capsule")
        cohort._claim_public_trajectories(owners, [row], profile, authorization, "whole-capsule")
        with self.assertRaisesRegex(ValueError, "across capsules is unsupported"):
            cohort._claim_public_trajectories(owners, [row], profile, authorization, "renamed-capsule")

    def test_all_six_source_classes_keep_actual_components_and_fixed_transport_reuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);path, digest, _ = fixture(root);index = cohort.load_index(path, digest)
            with self.source_patches():
                train = cohort.load_partition(index, "train", for_fit=True);calibration = cohort.load_partition(index, "calibration", for_fit=True)
            self.assertEqual(len(set(train["entry_components"])), 30);self.assertEqual(len(train["admitted"]), 30)
            self.assertEqual({values[3]["kind"] for values in train["loaded"]}, cohort.SOURCE_KINDS-{"measured_incremental_http_authorization_r08b"})
            self.assertTrue(train["provenance"]["oracle_inventory_sha256"]);self.assertIsNone(train["truth"])
            self.assertEqual(calibration["provenance"]["actual_connected_campaign_components"], 30)

    def test_defender_sources_reserved_all_parts_but_only_selected_body_loaded(self):
        from test_defender_action_evidence_r08b import DefenderActionEvidenceTests
        helper = DefenderActionEvidenceTests(methodName="test_no_untyped_or_mutable_ledger")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);path, _, document = fixture(root)
            ledger_root, digest, options = helper.capsule(root/"train-actions")
            descriptor = {"root": str(ledger_root), "manifest_sha256": digest, **options}
            document["entries"][0]["defender_action_source"] = descriptor
            document["entries"][90]["defender_action_source"] = {"root": str(root/"unopened-test-actions"),
                "manifest_sha256": pin("reserved-test-ledger"), "enrollment_sha256": pin("reserved-test-enrollment"), "source_code_sha256": pin("reserved-reader")}
            index = cohort.load_index(path, write(path, document))
            self.assertEqual(len(index.audit["defender_source_reservations"]), 2)
            with self.source_patches():part = cohort.load_partition(index, "train", for_fit=True)
            self.assertEqual(set(part["actions"]), {"train-0"})
            self.assertEqual(cohort.resolve_actions(part), part["actions"])
            self.assertEqual(part["provenance"]["defender_action_sources"]["train-0"]["manifest_sha256"], digest)
            self.assertIs(cohort.resolve_actions(part, {"train-0": part["actions"]["train-0"]})["train-0"], part["actions"]["train-0"])
            with self.assertRaisesRegex(ValueError, "unreserved"):cohort.resolve_actions(part, {"arbitrary-case": part["actions"]["train-0"]})
            from defender_action_evidence_r08b import load_defender_actions
            other_root, other_digest, other_options = helper.capsule(root/"unreserved-identical-copy")
            other = load_defender_actions(other_root, other_digest, **other_options)
            self.assertEqual(other_digest, digest)
            with self.assertRaisesRegex(ValueError, "four independently reserved"):cohort.resolve_actions(part, {"train-0": other})

    def test_absent_defender_source_stays_missing_and_extra_descriptor_fields_refuse(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);path, digest, document = fixture(root);index = cohort.load_index(path, digest)
            with self.source_patches():part = cohort.load_partition(index, "train")
            self.assertEqual(part["actions"], {})
            self.assertEqual(cohort.resolve_actions(part), {})
            document["entries"][0]["defender_action_source"] = {"root": str(root), "manifest_sha256": pin("manifest"),
                "enrollment_sha256": pin("enrollment"), "source_code_sha256": pin("reader"), "verified": True}
            with self.assertRaises(ValueError):cohort.load_index(path, write(path, document))

    def test_original_raw_receipt_and_old_kind_or_missing_actual_group_refuse(self):
        for mode in ("receipt", "legacy", "actor"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory);path, digest, _ = fixture(root);index = cohort.load_index(path, digest)
                def changed(entry):
                    rows, profile, native, manifest, auth = source_values(entry)
                    if mode == "receipt":auth.provenance["events"][rows[0]["events"][0]["event_id"]]["raw_first_receipt_epoch"] -= 100
                    elif mode == "legacy":manifest["kind"] = "measured_api_authorization_snapshot_first_receipts_v2"
                    else:auth.assessments_by_event[rows[0]["events"][0]["event_id"]].to_dict = lambda: {"principal_id": "hidden-repeated-actor"}
                    return rows, profile, native, manifest, auth
                with self.source_patches(changed), self.assertRaises(ValueError):cohort.load_partition(index, "train")

    def predictions(self, result):
        rows = [{"sample_id": row["sample_id"], "predicted_state": None} for values in result["entity_views"] for row in values]
        return {name: copy.deepcopy(rows) for name in cohort.required_prediction_variants()}

    def test_predictions_fsync_before_any_oracle_read_and_all_classes_are_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);path, digest, _ = fixture(root);index = cohort.load_index(path, digest);order = []
            with self.source_patches():result = cohort.load_partition(index, "test")
            original_fsync = cohort.os.fsync
            def synced(fd):order.append("fsync");return original_fsync(fd)
            with patch.object(cohort.os, "fsync", side_effect=synced):seal = cohort.seal_predictions(index, root/"predictions.json", self.predictions(result), candidate_manifest_sha256=pin("fixed-candidate"))
            original_read = cohort.protected._read
            def read(candidate, *args, **kwargs):
                if "private" in Path(candidate).parts:order.append("oracle");self.assertIn("fsync", order)
                return original_read(candidate, *args, **kwargs)
            def project(batch, *args, **kwargs):return {"sample_id": fake_views(batch)[0]["sample_id"]}
            def resolve(timeline, raw, digest):
                sample = json.loads(raw)["sample_id"]
                return {"labels": [{"sample_id": sample, "state_label": int(sample.rsplit("-", 1)[1])%6}]}
            with patch.object(cohort.protected, "_read", side_effect=read), patch.object(cohort.oracle, "load_reviewed_timeline", return_value="external-review-fixture"), \
                    patch.object(cohort.oracle, "project_admitted_receipts", side_effect=project), patch.object(cohort.oracle, "resolve_receipt_labels", side_effect=resolve), \
                    patch.object(cohort.oracle, "unknown_session_roles", side_effect=lambda **kwargs: cohort.oracle.merge_session_roles([])):
                truth = cohort.load_partition_truth(index, "test", prediction_seal=seal)
            self.assertEqual(set(truth["truth"].values()), set(range(6)));self.assertLess(order.index("fsync"), order.index("oracle"))

    def test_fsync_failure_tamper_wrong_index_or_missing_variant_cannot_unlock_truth(self):
        for mode in ("fsync", "tamper", "wrong_index", "missing_variant", "missing_sample"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as directory:
                root = Path(directory);path, digest, _ = fixture(root);index = cohort.load_index(path, digest)
                with self.source_patches():result = cohort.load_partition(index, "test")
                predictions = self.predictions(result)
                if mode == "missing_variant":predictions.pop(next(iter(predictions)))
                if mode == "missing_sample":next(iter(predictions.values())).pop()
                if mode in {"fsync", "missing_variant", "missing_sample"}:
                    with patch.object(cohort.os, "fsync", side_effect=OSError("fixture disk refusal") if mode == "fsync" else None):
                        with self.assertRaises((ValueError, OSError)):cohort.seal_predictions(index, root/"predictions.json", predictions, candidate_manifest_sha256=pin("candidate"))
                    with self.assertRaises(ValueError):cohort.load_partition_truth(index, "test")
                    continue
                seal = cohort.seal_predictions(index, root/"predictions.json", predictions, candidate_manifest_sha256=pin("candidate"))
                if mode == "tamper":Path(seal.path).write_bytes(b"changed after fsync")
                else:
                    other = cohort.load_index(path, digest)
                    object.__setattr__(other, "sha256", pin("different-index"));other._loaded["test"] = index._loaded["test"];index = other
                with self.assertRaises(ValueError):cohort.load_partition_truth(index, "test", prediction_seal=seal)


if __name__ == "__main__":unittest.main()
