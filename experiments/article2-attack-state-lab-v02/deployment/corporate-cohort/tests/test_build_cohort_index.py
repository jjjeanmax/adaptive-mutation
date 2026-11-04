"""Artificial reservation metadata only; no measured corpus/model/traffic."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid

HERE=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location("cohort_index_fixture",HERE/"build_cohort_index.py")
builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(builder)


def write(path,value):
    raw=(json.dumps(value,sort_keys=True)+"\n").encode();path.write_bytes(raw);return builder.train.sha(raw)


def fixture(root,*,refused=()):
    creation=json.loads((HERE/"validation/eve-materials-preparation-20261104T191843Z.json").read_bytes())["public_materials"]
    descriptors=[];receipts={};entries={};forbidden=set();publication="a"*64;profile=builder.train.sha(b"public profile fixture")
    for case in builder.CASE_ORDER:
        split=case[:2];number=int(case[3:]);part=builder.PARTITION[split];folder=root/case;folder.mkdir()
        prepared=folder/"prepared";prepared.mkdir();annotations=folder/"annotations";annotations.mkdir()
        uid=str(uuid.uuid5(uuid.NAMESPACE_URL,"artificial-metadata-fixture/"+case));native=number in(5,6,7,10,11,12,13)
        capture=builder.train.sha((case+" capture").encode());windows=builder.train.sha((case+" windows").encode())
        payload={"profile.json":profile,"windows.jsonl":windows,"collector.json":builder.train.sha((case+" collector").encode()),"context-enrichment.json":builder.train.sha((case+" context").encode())}
        identities=["principal:"+("emp"if number in(1,2)else"qa")+"_"+split]
        if native:identities += ["principal:dmz_svc_"+split,"certificate:"+creation["native_client_certificate_sha256"]["qa_"+split]]
        entry={"capture_id":uid,"partition":part,"prepared_manifest":str(prepared/"manifest.json"),"prepared_manifest_sha256":builder.train.sha((case+" prepared manifest").encode()),
            "windows":str(prepared/"windows.jsonl"),"windows_sha256":windows,"labels":str(annotations/"labels.json"),"payload_artifacts":payload,
            "groups":{"capture":[capture],"identity":identities,"session":["family_sha256:"+builder.train.sha(case.encode()),
                ("native_session:"+builder.train.sha((case+" session").encode()))if native else("api_session:"+str(uuid.uuid5(uuid.NAMESPACE_DNS,case)))],
                "campaign":[publication+":identity-cohort:"+split]}}
        state=(0 if number<=7 else{8:1,9:2,10:3,11:4,12:5,13:3}[number])if case not in refused else None
        status="confirmed"if case not in refused else"failed_or_refused_preserved"
        truth=[{"family_id":"artificial-family-"+case,"window_index":0,"state_label":state}]
        proof={"schema_version":1,"kind":"independent_case_action_audit_verification","status":status,"case_id":case,
            "model_predictions_used":False,"observations_modified":False,"complete_snapshot_for_annotation_only":True,
            "raw_payload_sha256":payload,"raw_capture_manifest_sha256":[capture],"actual_event_ids":["artificial-event-"+case],"ground_truth":truth}
        proof_path=annotations/"verification-receipt.json";proof_raw=(json.dumps(proof,sort_keys=True)+"\n").encode();proof_sha=builder.train.sha(proof_raw)
        labels={"schema_version":1,"kind":"independent_window_state_labels","windows_sha256":windows,
            "annotation_sources":{"verification":{"kind":"protected_target_audit","path":str(proof_path),"sha256":proof_sha}},
            "labels":[{**row,"evidence_refs":["verification"]}for row in truth]}
        labels_raw=(json.dumps(labels,sort_keys=True)+"\n").encode();entry["labels_sha256"]=builder.train.sha(labels_raw)
        if split!="te":proof_path.write_bytes(proof_raw);(annotations/"labels.json").write_bytes(labels_raw)
        else:forbidden.update({str(proof_path),str(annotations/"labels.json"),str(prepared/"manifest.json"),*[str(prepared/name)for name in payload]})
        ep=folder/"entry.json";entry_sha=write(ep,entry)
        counts=None if split=="te"else{"known":int(state is not None),"unknown":int(state is None),"state_counts":{"q"+str(q):int(state==q)for q in range(6)}}
        control_sha=builder.train.sha((case+" control").encode())
        receipt={"schema_version":1,"kind":"completed_case_preparation_and_independent_annotation","status":"prepared_and_annotated"if status=="confirmed"else"prepared_annotation_refused_preserved",
            "case_id":case,"case_uuid":uid,"partition":part,"entry_path":str(ep),"entry_sha256":entry_sha,
            "control_receipt":{"path":str(folder/"control.json"),"sha256":control_sha},"shared_publication_manifest_sha256":publication,
            "shared_platform":builder.PLATFORM,"validation_design":{**builder.DESIGN,"identity_cohort":split},
            "annotation_verification":{"path":str(proof_path),"sha256":proof_sha,"status":status},"observation_counts":{"events":1,"windows":1},
            "annotation_counts":counts,"test_annotation_counts_sealed":split=="te","prepared_capsule":{"path":str(prepared),"manifest_sha256":entry["prepared_manifest_sha256"]},
            "public_profile":{"path":str(folder/"profile.json"),"sha256":profile},"input_pins":{"control_receipt":control_sha,"public_profile":profile},
            "model_predictions_used":False,"source_inputs_modified":False}
        rp=folder/"preparation-receipt.json";pin=write(rp,receipt);descriptors.append({"path":str(rp),"sha256":pin});receipts[case]=receipt;entries[case]=entry
    index={"schema_version":1,"kind":"independently_pinned_prepared_case_inventory","preparations":descriptors};path=root/"inputs.json";pin=write(path,index)
    return path,pin,index,receipts,entries,forbidden


class BuildCohortIndexTests(unittest.TestCase):
    def test_all39_reserved_without_opening_any_test_body_and_design_explicit(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,pin,_,_,_,forbidden=fixture(root);original=builder.train._read
            def guarded(path,*args,**kw):
                self.assertNotIn(str(path),forbidden);return original(path,*args,**kw)
            with patch.object(builder.train,"_read",side_effect=guarded):result=builder.build(path,pin,root/"output")
            index=json.loads(Path(result["cohort_index"]).read_bytes());report=json.loads(Path(result["design_report"]).read_bytes())
            self.assertEqual(len(index["entries"]),39);self.assertEqual(index["decision_policy"],builder.POLICY)
            self.assertEqual(len(report["test_payload_reservations"]),13);self.assertTrue(report["software_fit_requirements_met"])
            self.assertFalse(report["test_observation_label_or_verification_bodies_opened"])
            self.assertFalse(report["validation_design"]["unseen_scenario_families_claimed"])
            self.assertTrue(report["shared_platform"]["shared_across_partitions"])

    def test_refused_annotation_and_unknown_window_remain_in_cohort_and_counts(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,pin,_,_,_,_=fixture(root,refused=("tr-10","te-10"));result=builder.build(path,pin,root/"output")
            report=json.loads(Path(result["design_report"]).read_bytes())
            self.assertEqual(report["annotation_refused_cases_preserved"],["tr-10","te-10"])
            self.assertEqual(report["train_validation_annotation_counts"]["train"]["unknown"],1)
            self.assertEqual(report["train_validation_annotation_counts"]["train"]["known"],12)
            self.assertEqual(len(report["ordered_case_ids"]),39)

    def test_unmet_fit_minima_report_failure_without_dropping_or_relabeling_cases(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,pin,_,_,_,_=fixture(root,refused=tuple("tr-"+str(i).zfill(2)for i in range(1,8)))
            result=builder.build(path,pin,root/"output");report=json.loads(Path(result["design_report"]).read_bytes())
            self.assertFalse(result["software_fit_requirements_met"])
            self.assertEqual(report["train_validation_annotation_counts"]["train"]["state_counts"]["q0"],0)
            self.assertEqual(report["train_validation_annotation_counts"]["train"]["unknown"],7)
            self.assertEqual(len(json.loads(Path(result["cohort_index"]).read_bytes())["entries"]),39)
            self.assertEqual(report["software_fit_requirements"]["at_least5_known_benign_train_windows"],False)

    def test_omitting_hard_case_duplicate_or_reusing_identity_refuses(self):
        for mutation in("omit","duplicate","cross_identity"):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);path,_,index,receipts,entries,_=fixture(root)
                if mutation=="omit":index["preparations"].pop()
                elif mutation=="duplicate":index["preparations"][-1]=copy.deepcopy(index["preparations"][0])
                else:
                    entry=entries["va-01"];entry["groups"]["identity"].append("principal:emp_tr")
                    receipt=receipts["va-01"];receipt["entry_sha256"]=write(Path(receipt["entry_path"]),entry)
                    descriptor=index["preparations"][13];descriptor["sha256"]=write(Path(descriptor["path"]),receipt)
                pin=write(path,index)
                with self.assertRaises(ValueError):builder.build(path,pin,root/"output")
                self.assertFalse((root/"output").exists())

    def test_unsealed_test_summary_or_falsified_campaign_independence_refuses(self):
        for mutation in("unsealed","campaign"):
            with self.subTest(mutation=mutation),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);path,_,index,receipts,_,_=fixture(root);receipt=receipts["te-01"]
                if mutation=="unsealed":receipt["test_annotation_counts_sealed"]=False
                else:receipt["validation_design"]["campaign_group_semantics"]="independent_real_campaign"
                descriptor=index["preparations"][26];descriptor["sha256"]=write(Path(descriptor["path"]),receipt);pin=write(path,index)
                with self.assertRaises(ValueError):builder.build(path,pin,root/"output")

    def test_train_annotation_cannot_read_a_reserved_test_observation(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path,_,index,receipts,entries,_=fixture(root)
            entry=entries["tr-01"];labels_path=Path(entry["labels"]);labels=json.loads(labels_path.read_bytes())
            labels["annotation_sources"]["verification"]={"kind":"protected_target_audit","path":entries["te-01"]["windows"],"sha256":entries["te-01"]["windows_sha256"]}
            entry["labels_sha256"]=write(labels_path,labels);receipt=receipts["tr-01"];receipt["entry_sha256"]=write(Path(receipt["entry_path"]),entry)
            descriptor=index["preparations"][0];descriptor["sha256"]=write(Path(descriptor["path"]),receipt);pin=write(path,index)
            with self.assertRaisesRegex(ValueError,"reserved cohort/test artifact"):builder.build(path,pin,root/"output")


if __name__=="__main__":unittest.main()
