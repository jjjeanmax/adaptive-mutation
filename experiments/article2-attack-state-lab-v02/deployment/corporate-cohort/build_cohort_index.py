"""Reserve all39 prepared cases without fitting or opening held-out test bodies.

This audits trusted preparation metadata and preserves unknown/refused cases.
It discloses identity-held-out cohorts sharing scenarios, time and one platform;
the rigid trainer's campaign token denotes that disclosed identity cohort only.
"""
from __future__ import annotations
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import sys
import uuid

HERE=Path(__file__).resolve().parent;LAB=HERE.parents[1]
if str(LAB)not in sys.path:sys.path.insert(0,str(LAB))
import corporate_train as train

PARTITION={"tr":"train","va":"validation","te":"test"}
CASE_ORDER=[f"{split}-{number:02d}"for split in PARTITION for number in range(1,14)]
POLICY={"max_validation_fpr":.05,"max_selective_risk":.10,"min_coverage":.70,"min_sources":1}
PLATFORM={"platform_id":"existing-seven-node-eve-ng-lab02","shared_across_partitions":True}
DESIGN={"mode":"identity_held_out_shared_scenarios_time_platform",
    "campaign_group_semantics":"shared_publication_identity_cohort_not_independent_campaign",
    "unseen_scenario_families_claimed":False,"independent_organizations_claimed":False}
RECEIPT_FIELDS={"schema_version","kind","status","case_id","case_uuid","partition","entry_path","entry_sha256",
    "control_receipt","shared_publication_manifest_sha256","shared_platform","validation_design","annotation_verification",
    "observation_counts","annotation_counts","test_annotation_counts_sealed","prepared_capsule","public_profile",
    "input_pins","model_predictions_used","source_inputs_modified"}


def require(condition,reason):
    if not condition:raise ValueError(reason)


def document(path,pin,limit=1024*1024):return train.strict_json(train._read(path,pin,limit))


def fields(value,expected,reason):require(isinstance(value,dict)and set(value)==set(expected),reason)


def _identity_groups(entry,case):
    split=case[:2];number=int(case[3:]);groups=entry.get("groups",{})
    require(isinstance(groups,dict)and set(groups)==train.GROUPS,"all conservative leakage groups required")
    identities=groups["identity"];sessions=groups["session"]
    require(isinstance(identities,list)and isinstance(sessions,list),"actual identity/session group tokens required")
    role="emp"if number in(1,2)else"qa"
    expected={"principal:"+role+"_"+split}
    native=number in(5,6,7,10,11,12,13)
    if native:expected.add("principal:dmz_svc_"+split)
    principals={value for value in identities if isinstance(value,str)and value.startswith("principal:")}
    require(expected<=principals and principals<={"principal:"+name+"_"+split for name in("emp","qa","dmz_svc")},"predeclared and observed actual principals must retain their cohort")
    creation=train.strict_json((HERE/"validation/eve-materials-preparation-20261104T191843Z.json").read_bytes())["public_materials"]
    allowed={"certificate:"+creation["native_client_certificate_sha256"][name+"_"+split]for name in("qa","dmz_svc")}
    require(all(value in principals or value in allowed for value in identities),"unknown or cross-cohort identity token")
    require(not native or any(value.startswith("certificate:")for value in identities),"native identity groups must include actual TLS peer fingerprint")
    require(any(isinstance(value,str)and re.fullmatch(r"family_sha256:[a-f0-9]{64}",value)for value in sessions),"observed family group required")
    for token in sessions:
        require(isinstance(token,str)and (re.fullmatch(r"family_sha256:[a-f0-9]{64}",token)is not None
            or re.fullmatch(r"native_session:[a-f0-9]{64}",token)is not None
            or re.fullmatch(r"api_session:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",token)is not None),"actual server family/session token required")
    require(any(token.startswith("native_session:"if native else"api_session:")for token in sessions),"raw actual server sessions must remain grouped")


def _receipt(path,pin):
    value=document(path,pin);fields(value,RECEIPT_FIELDS,"closed independently pinned preparation receipt required")
    require(value["schema_version"]==1 and value["kind"]=="completed_case_preparation_and_independent_annotation"
        and value["status"]in{"prepared_and_annotated","prepared_annotation_refused_preserved"},"completed preparation preserving annotation failures required")
    case=value["case_id"];require(case in CASE_ORDER,"all fixed case identities required")
    split=case[:2];require(value["partition"]==PARTITION[split],"case/partition differs from original identity cohort")
    require(isinstance(value["case_uuid"],str)and str(uuid.UUID(value["case_uuid"]))==value["case_uuid"],"opaque actual case UUID required")
    require(train._digest(value["shared_publication_manifest_sha256"])and value["shared_platform"]==PLATFORM,"shared publication/platform must remain explicit")
    require(value["validation_design"]=={**DESIGN,"identity_cohort":split},"identity-only held-out design disclosure required")
    require(value["model_predictions_used"]is False and value["source_inputs_modified"]is False,"model-free unmodified preparation required")
    require(isinstance(value["input_pins"],dict)and {"control_receipt","public_profile"}<=set(value["input_pins"])
        and all(isinstance(name,str)and train._digest(pin)for name,pin in value["input_pins"].items()),"original independent preparation input pins required")
    for key in("control_receipt","annotation_verification","prepared_capsule","public_profile"):
        descriptor=value[key];expected={"path","sha256","status"}if key=="annotation_verification"else {"path","manifest_sha256"}if key=="prepared_capsule"else{"path","sha256"}
        fields(descriptor,expected,"pinned preparation artifact descriptor required")
        digest=descriptor["manifest_sha256"]if key=="prepared_capsule"else descriptor["sha256"]
        require(isinstance(descriptor["path"],str)and Path(descriptor["path"]).is_absolute()and train._digest(digest),"absolute preparation artifact pin required")
    annotation=value["annotation_verification"]
    require(annotation["status"]in{"confirmed","failed_or_refused_preserved"}
        and(value["status"]=="prepared_and_annotated")== (annotation["status"]=="confirmed"),"annotation verification/refusal status mismatch")
    counts=value["observation_counts"];fields(counts,{"events","windows"},"explicit complete observed counts required")
    require(all(type(counts[name])is int and counts[name]>0 for name in counts),"nonempty observed event/window inventory required")
    if split=="te":
        require(value["test_annotation_counts_sealed"]is True and value["annotation_counts"]is None,"held-out annotation counts must remain sealed")
    else:
        require(value["test_annotation_counts_sealed"]is False,"training/validation annotation counts required")
        summary=value["annotation_counts"];fields(summary,{"known","unknown","state_counts"},"known and unknown counts must remain separate")
        fields(summary["state_counts"],{"q"+str(q)for q in range(6)},"all6 state counts including q0 required")
        require(all(type(item)is int and item>=0 for item in [summary["known"],summary["unknown"],*summary["state_counts"].values()])
            and sum(summary["state_counts"].values())==summary["known"]and summary["known"]+summary["unknown"]==counts["windows"],"annotation counts omitted or relabeled observed windows")
    entry=document(value["entry_path"],value["entry_sha256"])
    require(entry.get("capture_id")==value["case_uuid"]and entry.get("partition")==value["partition"],"entry is not this actual prepared case")
    require(entry.get("groups",{}).get("campaign")==[value["shared_publication_manifest_sha256"]+":identity-cohort:"+split],"campaign group must disclose shared publication identity-cohort semantics")
    require(entry.get("prepared_manifest")==str(Path(value["prepared_capsule"]["path"])/"manifest.json")
        and entry.get("prepared_manifest_sha256")==value["prepared_capsule"]["manifest_sha256"],"prepared capsule reservation differs from preparation")
    require(entry.get("windows")==str(Path(value["prepared_capsule"]["path"])/"windows.jsonl"),"windows reservation must be the prepared sibling")
    require(isinstance(entry.get("payload_artifacts"),dict)and entry["payload_artifacts"].get("windows.jsonl")==entry.get("windows_sha256"),"complete measured payload inventory required")
    require(entry["payload_artifacts"].get("profile.json")==value["public_profile"]["sha256"]
        and value["input_pins"]["public_profile"]==value["public_profile"]["sha256"]
        and value["input_pins"]["control_receipt"]==value["control_receipt"]["sha256"],"public profile/control input pin association differs")
    _identity_groups(entry,case)
    return value,entry


def _non_test_annotation(receipt,entry,reserved):
    """Verify separate annotation evidence, never read a test observation/label."""
    proof=receipt["annotation_verification"];value=document(proof["path"],proof["sha256"],32*1024*1024)
    require(value.get("schema_version")==1 and value.get("kind")=="independent_case_action_audit_verification"
        and value.get("status")==proof["status"]and value.get("case_id")==receipt["case_id"]
        and value.get("model_predictions_used")is False and value.get("observations_modified")is False
        and value.get("complete_snapshot_for_annotation_only")is True,"separate independently verified annotation receipt required")
    require(value.get("raw_payload_sha256")==entry["payload_artifacts"],"annotation receipt is not bound to the complete reserved capsule")
    require(isinstance(value.get("raw_capture_manifest_sha256"),list)and set(value["raw_capture_manifest_sha256"])==set(entry["groups"]["capture"])
        and isinstance(value.get("actual_event_ids"),list)and len(value["actual_event_ids"])==len(set(value["actual_event_ids"]))==receipt["observation_counts"]["events"],"annotation source capture/event inventory differs")
    rows=value.get("ground_truth");require(isinstance(rows,list)and len(rows)==receipt["observation_counts"]["windows"],"every observed window must retain its annotation")
    joined=train.load_labels(entry,rows,reserved=reserved)
    require({(row["family_id"],row["window_index"]):row["state_label"]for row in rows}==joined,"labels differ from independent audit verification")
    require(all(state is None for state in joined.values())if proof["status"]!="confirmed"else True,"refused annotation must preserve unknown labels")
    count=Counter(state for state in joined.values()if state is not None)
    expected={"known":sum(count.values()),"unknown":len(joined)-sum(count.values()),"state_counts":{"q"+str(q):count[q]for q in range(6)}}
    require(expected==receipt["annotation_counts"],"preparation summary differs from independently bound labels")


def build(input_index_path,input_index_sha256,output):
    """Create rigid trainer index plus explicit independently pinned design report.

    The input contains39 {path,sha256} preparation-receipt descriptors. Test raw
    payloads, windows, labels and verification-receipt bodies remain unopened.
    """
    train._check_output(output)
    inputs=document(input_index_path,input_index_sha256)
    fields(inputs,{"schema_version","kind","preparations"},"closed prepared-case input index required")
    require(inputs["schema_version"]==1 and inputs["kind"]=="independently_pinned_prepared_case_inventory"
        and isinstance(inputs["preparations"],list)and len(inputs["preparations"])==39,"all39 prepared cases must be reserved, including refused annotations")
    values={};paths=set()
    for descriptor in inputs["preparations"]:
        fields(descriptor,{"path","sha256"},"pinned preparation receipt descriptor required")
        require(descriptor["path"]not in paths,"duplicate preparation receipt path")
        paths.add(descriptor["path"]);receipt,entry=_receipt(descriptor["path"],descriptor["sha256"])
        require(receipt["case_id"]not in values,"duplicate or omitted case")
        values[receipt["case_id"]]=(receipt,entry,descriptor)
    require(set(values)==set(CASE_ORDER),"all39 cases in all3 identity cohorts required")
    publication={receipt["shared_publication_manifest_sha256"]for receipt,_,_ in values.values()}
    require(len(publication)==1,"cases from different shared publications cannot be silently pooled")
    require(len({entry["capture_id"]for _,entry,_ in values.values()})==39,"actual case UUIDs must be distinct")
    index={"schema_version":1,"kind":"measured_corporate_state_cohort","annotation_authority":"independent_operator_and_protected_audit",
        "state_definitions":"lab02-q0-q5-v09","decision_policy":dict(POLICY),"entries":[values[case][1]for case in CASE_ORDER]}
    # Use the trainer's exact metadata/leakage audit before publishing; its
    # load_index is deliberately incapable of opening test observation bodies.
    import tempfile
    with tempfile.TemporaryDirectory(prefix="cohort-index-audit-",dir=Path(output).parent)as temporary:
        path=Path(temporary).resolve()/"cohort-index.json";raw=(json.dumps(index,sort_keys=True,indent=2)+"\n").encode();path.write_bytes(raw)
        checked=train.load_index(path,train.sha(raw))
    reserved=train._reserved_artifacts(checked,deny_test_roots=True)
    for receipt,entry,_ in values.values():
        if entry["partition"]!="test":_non_test_annotation(receipt,entry,reserved)
    support={part:Counter()for part in("train","validation")};unknown=Counter();known=Counter()
    for receipt,entry,_ in values.values():
        part=entry["partition"]
        if part!="test":
            support[part].update(receipt["annotation_counts"]["state_counts"]);known[part]+=receipt["annotation_counts"]["known"];unknown[part]+=receipt["annotation_counts"]["unknown"]
    requirements={"all6_train_states_present":all(support["train"]["q"+str(q)]>0 for q in range(6)),
        "at_least12_known_train_windows":known["train"]>=12,"at_least5_known_benign_train_windows":support["train"]["q0"]>=5,
        "validation_has_known_benign":support["validation"]["q0"]>0,"validation_has_known_attack":any(support["validation"]["q"+str(q)]>0 for q in range(1,6))}
    report={"schema_version":1,"kind":"identity_held_out_controlled_cohort_reservation_design",
        "cohort_index_sha256":train.sha(raw),"input_inventory_sha256":input_index_sha256,"shared_publication_manifest_sha256":next(iter(publication)),
        "shared_platform":dict(PLATFORM),"validation_design":dict(DESIGN),"ordered_case_ids":CASE_ORDER,
        "partition_case_counts":{part:13 for part in PARTITION.values()},"group_components":checked["_group_components"],
        "preparation_receipts":[values[case][2]for case in CASE_ORDER],
        "annotation_verification_reservations":[{"case_id":case,**values[case][0]["annotation_verification"]}for case in CASE_ORDER],
        "test_payload_reservations":[{"capture_id":entry["capture_id"],"prepared_manifest":entry["prepared_manifest"],"prepared_manifest_sha256":entry["prepared_manifest_sha256"],"payload_artifacts":entry["payload_artifacts"],"windows":entry["windows"],"windows_sha256":entry["windows_sha256"],"labels":entry["labels"],"labels_sha256":entry["labels_sha256"]}for _,entry,_ in values.values()if entry["partition"]=="test"],
        "annotation_refused_cases_preserved":[case for case in CASE_ORDER if values[case][0]["annotation_verification"]["status"]!="confirmed"],
        "train_validation_annotation_counts":{part:{"known":known[part],"unknown":unknown[part],"state_counts":dict(support[part])}for part in support},
        "software_fit_requirements":requirements,"software_fit_requirements_met":all(requirements.values()),
        "test_observation_label_or_verification_bodies_opened":False,"model_fitted":False,"thresholds_relaxed":False,
        "limits":["Identity-held-out controlled cases share scenario families, schedule, sensors and one EVE platform.",
            "Campaign tokens denote disclosed identity cohorts, not independent real campaigns or organizations.",
            "Software fit minima are not statistical power, accuracy, confidence calibration or corporate transfer validation.",
            "All39 cases, known q0, unknown annotations and future abstentions remain in their appropriate inventories/denominators.",
            "Held-out labels and payload bodies are first opened by the separate score stage, never fit or this builder."]}
    destination=train._new_output(output)
    with(destination/"cohort-index.json").open("xb")as stream:stream.write(raw)
    design_sha=train._json_file(destination/"design-report.json",report)
    return {"status":"cohort_metadata_reserved_not_fitted","cohort_index":str(destination/"cohort-index.json"),"cohort_index_sha256":train.sha(raw),"design_report":str(destination/"design-report.json"),"design_report_sha256":design_sha,"software_fit_requirements_met":all(requirements.values())}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument("--input-index",type=Path,required=True);parser.add_argument("--input-sha256",required=True);parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args();print(json.dumps(build(args.input_index,args.input_sha256,args.output),sort_keys=True))
