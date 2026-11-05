"""Four-part reservation/source-boundary fixtures; no measured data or model."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import enterprise_cohort_r08 as cohort


def pin(value):return hashlib.sha256(value.encode()).hexdigest()


def write(path,value):
    raw=(json.dumps(value,sort_keys=True)+"\n").encode();path.write_bytes(raw);return hashlib.sha256(raw).hexdigest()


def fixture(root):
    entries=[]
    for number,part in enumerate(cohort.PARTITIONS):
        folder=root/part;folder.mkdir();prepared=folder/"prepared";prepared.mkdir();annotations=folder/"annotations";annotations.mkdir()
        family=part+"-actual-server-session";window=number;windows_sha=pin(part+"windows")
        payload={"profile.json":pin("public profile"),"windows.jsonl":windows_sha,"collector.json":pin(part+"collector"),"context-enrichment.json":pin(part+"context")}
        proof_path=annotations/"proof.json";proof={"kind":"independent_case_action_audit_verification","status":"failed_or_refused_preserved"if part=="calibration"else"confirmed"}
        proof_sha=write(proof_path,proof)
        labels={"schema_version":1,"kind":"independent_window_state_labels","windows_sha256":windows_sha,
            "annotation_sources":{"audit":{"kind":"protected_target_audit","path":str(proof_path),"sha256":proof_sha}},
            "labels":[{"family_id":family,"window_index":window,"state_label":None if part=="calibration"else 0,"evidence_refs":["audit"]}]}
        entry={"capture_id":"actual-"+part,"partition":part,"prepared_manifest":str(prepared/"manifest.json"),"prepared_manifest_sha256":pin(part+"manifest"),
            "windows":str(prepared/"windows.jsonl"),"windows_sha256":windows_sha,"labels":str(annotations/"labels.json"),"labels_sha256":write(annotations/"labels.json",labels),
            "payload_artifacts":payload,"declared_interval":{"start_epoch":100+number*10,"end_epoch":110+number*10},
            "annotation_proofs":[{"kind":"protected_target_audit","path":str(proof_path),"sha256":proof_sha}],
            "groups":{"capture":[pin(part+"capture")],"session":["family_sha256:"+pin(family)],"identity":[part+"identity"],"campaign":[part+"independent-controlled-trajectory"]}}
        entries.append(entry)
    index={"schema_version":1,"kind":cohort.KIND,"protocol_sha256":cohort.PROTOCOL_SHA256,"annotation_authority":"independent_operator_and_protected_audit",
        "state_definitions":"lab02-q0-q5-v09","shared_platform":{"platform_id":"unit-fixture-only","shared_across_partitions":True,"shared_scenarios":True,"campaign_group_semantics":"independent controlled trajectory groups; no independent organization claim"},"entries":entries}
    path=root/"index.json";return path,write(path,index),index


def loaded_for(entry,*,received_epoch=None,kind="measured_api_authorization_snapshot_first_receipts_v2"):
    number=cohort.PARTITIONS.index(entry["partition"]);family=entry["partition"]+"-actual-server-session"
    row={"family_id":family,"window_index":number,"clock_domain":"run_relative","run_start_epoch":100.,"window_seconds":1.,
        "events":[{"event_id":entry["partition"]+"immutable-event","source":"http","operation":"http_request","occurred_s":number*10+.5,"received_s":number*10+1. if received_epoch is None else received_epoch-100.}]}
    manifest={"schema_version":2,"kind":kind,"files_sha256":entry["payload_artifacts"],"first_receipt_preserved":True,"future_identity_enrichment_used":False,
        "ground_truth_used":False,"model_fitted":False,"window_count":1,"event_count":1,"captures":[{"manifest_sha256":entry["groups"]["capture"][0]}]}
    return [row],{"enrolled":"source fixture only"},None,manifest,SimpleNamespace(snapshot_sha256=pin("typed context fixture"),assessments_by_event={},provenance={})


class EnterpriseCohortR08Tests(unittest.TestCase):
    def test_metadata_only_reserves_complete_test_and_for_fit_refuses_before_read(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,digest,value=fixture(root);test=value["entries"][-1]
            coverage=root/"test"/"monitor.json";test["coverage_artifact"]={"path":str(coverage),"sha256":pin("not opened"),"monitor_id":"enrolled-monitor-reservation"}
            digest=write(path,value)
            for proof in test["annotation_proofs"]:Path(proof["path"]).unlink()
            Path(test["labels"]).unlink()
            original=cohort.protected._read
            def only_index(candidate,*args,**kw):
                self.assertEqual(Path(candidate),path);return original(candidate,*args,**kw)
            with patch.object(cohort.protected,"_read",side_effect=only_index):
                checked=cohort.load_index(path,digest)
                with self.assertRaisesRegex(ValueError,"cannot be opened for fitting"):cohort.load_partition(checked,"test",for_fit=True)
            reserved=[r for r in checked.audit["artifact_reservations"]if r["partition"]=="test"]
            self.assertIn("coverage",{r["role"]for r in reserved});self.assertIn("annotation_proof",{r["role"]for r in reserved})
            detached=checked["entries"];detached[-1]["partition"]="train";self.assertEqual(checked["entries"][-1]["partition"],"test")
            with self.assertRaises(AttributeError):checked.sha256="changed"

    def test_metadata_rejects_chronology_group_leakage_or_unreserved_proofs(self):
        for mutation in("chronology","session","campaign","proofs","payload","external_kind"):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);path,_,value=fixture(root)
                if mutation=="chronology":value["entries"][1]["declared_interval"]["start_epoch"]=109
                elif mutation in{"session","campaign"}:value["entries"][2]["groups"][mutation]=value["entries"][0]["groups"][mutation]
                elif mutation=="proofs":value["entries"][3]["annotation_proofs"]=[]
                elif mutation=="payload":value["entries"][3]["payload_artifacts"].pop("profile.json")
                else:value["kind"]="partial_lanl_unlabeled_anomaly_task"
                digest=write(path,value)
                with self.assertRaises(ValueError):cohort.load_index(path,digest)

    def test_partition_keeps_unknown_windows_and_calls_role_admission_before_return(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,digest,_=fixture(root);index=cohort.load_index(path,digest)
            with patch.object(cohort.protected,"load_authorized_observations",side_effect=loaded_for),patch.object(cohort,"admit_inputs",return_value="typed fixture batch")as admission:
                result=cohort.load_partition(index,"calibration",for_fit=True)
            self.assertEqual(result["truth"],{("calibration-actual-server-session",1):None})
            self.assertEqual(result["provenance"]["observed_windows"],1);self.assertEqual(result["admitted"],["typed fixture batch"])
            self.assertEqual(result["coverage"][0]["state"],"unobserved");self.assertEqual(result["coverage"][0]["reason"],"coverage_not_supplied")
            self.assertEqual(admission.call_count,1);self.assertEqual(len(result["loaded"][0]),5)

    def test_actual_receipts_must_match_declared_partition_and_legacy_capsule_refuses(self):
        for mode in("outside","legacy","role_not_enrolled"):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);path,digest,_=fixture(root);index=cohort.load_index(path,digest)
                def loader(entry):return loaded_for(entry,received_epoch=200. if mode=="outside"else None,kind="measured_polling_first_receipts_not_continuous_sensor_delivery"if mode=="legacy"else"measured_api_authorization_snapshot_first_receipts_v2")
                with patch.object(cohort.protected,"load_authorized_observations",side_effect=loader),patch.object(cohort,"admit_inputs",side_effect=ValueError("role enrollment unavailable")if mode=="role_not_enrolled"else None):
                    with self.assertRaises(ValueError):cohort.load_partition(index,"train",labels=False,for_fit=True)

    def test_pinned_actor_coverage_flags_never_become_healthy_idle(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,_,value=fixture(root);monitor=root/"actor-claims-coverage.json";digest=write(monitor,{"healthy_idle":True,"verified":True})
            value["entries"][0]["coverage_artifact"]={"path":str(monitor),"sha256":digest,"monitor_id":"claimed-monitor"};index=cohort.load_index(path,write(path,value))
            with patch.object(cohort.protected,"load_authorized_observations",side_effect=loaded_for),patch.object(cohort,"admit_inputs",return_value="typed fixture batch"):
                result=cohort.load_partition(index,"train",labels=False,for_fit=True)
            self.assertIsNone(result["truth"]);self.assertEqual(result["coverage"][0]["state"],"unobserved")
            self.assertEqual(result["coverage"][0]["reason"],"monitor_artifact_not_independently_admitted")

    def test_actual_admitted_identity_cannot_hide_behind_different_metadata_group(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,digest,_=fixture(root);index=cohort.load_index(path,digest)
            def loader(entry):
                rows,profile,native,manifest,authorization=loaded_for(entry)
                authorization.assessments_by_event={rows[0]["events"][0]["event_id"]:SimpleNamespace(available=True,to_dict=lambda:{"principal_id":"same-actual-principal"})}
                return rows,profile,native,manifest,authorization
            with patch.object(cohort.protected,"load_authorized_observations",side_effect=loader),patch.object(cohort,"admit_inputs",return_value="typed fixture batch"):
                with self.assertRaisesRegex(ValueError,"actual admitted actor"):cohort.load_partition(index,"train",labels=False,for_fit=True)

    def test_failed_annotation_cannot_turn_into_known_q0_and_undeclared_source_refuses(self):
        for mode in("failed_q0","unreserved_source"):
            with self.subTest(mode=mode),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);path,_,value=fixture(root);entry=value["entries"][1];labels_path=Path(entry["labels"]);labels=json.loads(labels_path.read_bytes())
                if mode=="failed_q0":labels["labels"][0]["state_label"]=0
                else:labels["annotation_sources"]["audit"]["path"]=str(root/"undeclared-proof.json")
                entry["labels_sha256"]=write(labels_path,labels);index=cohort.load_index(path,write(path,value))
                with patch.object(cohort.protected,"load_authorized_observations",side_effect=loaded_for),patch.object(cohort,"admit_inputs",return_value="typed fixture batch"):
                    with self.assertRaises(ValueError):cohort.load_partition(index,"calibration",for_fit=True)


if __name__=="__main__":unittest.main()
