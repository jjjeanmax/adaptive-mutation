"""Four-part source-admitted r08b fitting and sealed held-out entity replay.

Feature construction precedes label access. TEST oracle bodies are opened only
after every variant and diagnostic prediction inventory is durably persisted.
Refusals are results, and unknown/abstained observations stay in denominators.
"""
from __future__ import annotations

import argparse
from collections import defaultdict,Counter
import copy
from importlib.metadata import version
import io
import json
from pathlib import Path

import joblib
import numpy as np
from sklearn.metrics import precision_recall_fscore_support

import corporate_train as protected
import enterprise_cohort_r08b as cohort
import enterprise_features_r08b as features
import enterprise_runtime_r08b as runtime
from enterprise_train_r08 import _source_pins
from probability_calibration import fit_temperature, apply_temperature, select_policy
import probability_calibration as calibration_tools

PROTOCOL_SHA256 = features.PROTOCOL_SHA256
VARIANTS = runtime.VARIANTS
SCORED_VARIANTS = runtime.ALL_VARIANTS+(runtime.ACTION_ONLY,)
POLICY_MIN_GROUPS_PER_STATE = runtime.POLICY_MIN_GROUPS_PER_STATE


def _packages():return {n:version(n)for n in("numpy","scipy","scikit-learn","joblib")}


def _check_sources(pins):
    if pins != _source_pins():raise ValueError("research sources changed; candidate/report not sealed")


def _write_manifest(out, report):
    _check_sources(report["source_sha256_utf8_lf"])
    protected._json_file(out/"training-manifest.json",report)
    return report


def _groups(part):
    values = part.get("entry_components")
    if not isinstance(values,list) or len(values) != len(part["entries"]):
        raise ValueError("actual admitted actor/session/capture component mapping required")
    return values


def _entry_action(part,entry,resolved):
    """Measured context comes from pre-reserved cohort source admission only."""
    descriptor=entry.get("defender_action_source")
    ledger=resolved.get(entry["capture_id"])
    if descriptor is None:
        if ledger is not None:raise ValueError("unreserved defender context cannot affect a measured score")
        return None
    from defender_action_evidence_r08b import AdmittedDefenderActions
    if not isinstance(ledger,AdmittedDefenderActions)or getattr(ledger,"manifest_sha256",None)!=descriptor["manifest_sha256"]:
        raise ValueError("reserved independently admitted defender context required")
    return ledger


def _prepared(part, actions=None):
    if actions is not None:raise ValueError("unreserved defender action overrides forbidden in measured fitting")
    rows = [];resolved=cohort.resolve_actions(part)
    for batch,entry,group in zip(part["admitted"],part["entries"],_groups(part)):
        ledger = _entry_action(part,entry,resolved)
        prepared = features.prepare_features(batch,action_admission=ledger)
        for row in prepared:
            row.update(capture_id=entry["capture_id"],independent_group=group,
                session_id=row["server_session_id"] or "unresolved:"+row["sample_id"])
        rows.extend(prepared)
    expected = {r["sample_id"] for views in part["entity_views"] for r in views}
    if {r["sample_id"] for r in rows} != expected or len(rows) != len(expected):
        raise ValueError("training features differ from reserved label-free entity projection")
    return rows


def _inventory_pins(part):
    return {key: part["provenance"][key] for key in ("source_inventory_sha256", "oracle_inventory_sha256")}


def _memory_streams(rows, truth, label_details, entries):
    details = {r["sample_id"]:r for r in label_details};entry_by_capture = {e["capture_id"]:e for e in entries}
    grouped = defaultdict(list)
    for row in rows:
        if not isinstance(row.get("independent_group"),str) or not row["independent_group"]:
            raise ValueError("audited actual TRAIN component required for memory dependence")
        key = (row["public_entity_id"] or "unresolved:"+row["sample_id"],row["server_session_id"] or "unresolved",
            row["target_scope_id"],row["reference_clock_id"],row["run_start_epoch"],row["capture_id"])
        grouped[key].append(row)
    result = [];equal_receipt_groups = 0
    for key, values in sorted(grouped.items(),key=lambda x:str(x[0])):
        values.sort(key=lambda r:r["model_asof_s"])
        chunks=[];current=[];current_episode=None
        # First follow PUBLIC chronology. Pre-grouping by private episode would
        # incorrectly join two known endpoints across an unbound unknown row.
        for row in values:
            episode=details[row["sample_id"]].get("oracle_episode_ref")
            if episode is None:
                if truth[row["sample_id"]]is not None:raise ValueError("known TRAIN target requires independently reviewed oracle episode")
                if current:chunks.append((current_episode,current));current=[]
                chunks.append(("unbound-unknown:"+row["sample_id"],[row]));current_episode=None
            else:
                if current and episode!=current_episode:chunks.append((current_episode,current));current=[]
                current_episode=episode;current.append(row)
        if current:chunks.append((current_episode,current))
        if len({r["model_asof_s"] for r in values}) != len(values):
            # No invented spacing: tied endpoints remain independent singleton
            # TRAIN starts. This removes pairs and records a readiness refusal.
            equal_receipt_groups += 1
            counts=defaultdict(int)
            for row in values:counts[row["model_asof_s"]]+=1
            fragmented=[]
            for episode,chunk in chunks:
                segment=[]
                for row in chunk:
                    if counts[row["model_asof_s"]]>1:
                        if segment:fragmented.append((episode,segment));segment=[]
                        fragmented.append((episode,[row]))
                    else:segment.append(row)
                if segment:fragmented.append((episode,segment))
            chunks=fragmented
        entry = entry_by_capture[key[-1]]
        components={row["independent_group"] for row in values}
        if len(components)!=1:raise ValueError("one audited actual component per memory trajectory required")
        component="audited-actual-component:"+next(iter(components))
        for episode,chunk in chunks:
            result.append({"stream_id":runtime.canonical_sha256([key,episode,[r["sample_id"] for r in chunk]]),
                "entity_id":key[0],"scope_id":key[2] or "unresolved-scope", "episode_id":runtime.canonical_sha256([
                    entry["label_oracle"]["timeline"]["sha256"],episode,key[0],key[3],key[4]]),
                "clock_id":runtime.canonical_sha256([key[3],key[4]]),
                # The cohort already unions original actors, source captures,
                # private oracle evidence and campaigns, with its reviewed
                # fixed-platform nuisance exceptions. Re-unioning declared
                # tokens here could either lose oracle links or reintroduce
                # excluded nuisance links. Preserve those tokens only in the
                # artifact's provenance, not as another dependence estimator.
                "dependence_groups":{kind:[component] for kind in ("capture","session","identity","campaign")},
                "samples":[{"original_receipt_s":r["model_asof_s"],"state_label":truth[r["sample_id"]],"discontinuity":False} for r in chunk]})
    return result,equal_receipt_groups


def _memory_dependence_provenance(rows,entries):
    components=defaultdict(set)
    for row in rows:components[row["capture_id"]].add(row["independent_group"])
    if any(len(values)!=1 for values in components.values()):
        raise ValueError("one audited actual component per source capture required")
    return {"numerical_dependence":"audited_actual_connected_components_only",
        "captures":[{"capture_id":entry["capture_id"],
            "actual_component":next(iter(components[entry["capture_id"]])),
            "declared_groups_provenance_only":copy.deepcopy(entry["groups"])}
            for entry in entries if entry["capture_id"] in components]}


def _scores(part,bundle,variant,*,actions=None,quality=False):
    if actions is not None:raise ValueError("unreserved defender action overrides forbidden in measured scoring")
    rows = [];resolved=cohort.resolve_actions(part)
    for batch,entry,group in zip(part["admitted"],part["entries"],_groups(part)):
        ledger = _entry_action(part,entry,resolved)
        value = runtime.score_candidate(batch,bundle,variant=variant,action_admission=ledger,apply_quality_support=quality)
        rows.extend({**row,"independent_group":group,"capture_id":entry["capture_id"]} for row in value["results"])
    return rows


def _quality_support(calibration,policy,calibration_truth,policy_truth):
    output = {}
    for name,rows,truth in (("calibration_groups",calibration,calibration_truth),("policy_groups",policy,policy_truth)):
        groups = defaultdict(set)
        for row in rows:
            if truth[row["sample_id"]] is not None and row["final_uncalibrated_distribution"] is not None:
                groups[row["quality_stratum"]].add(row["independent_group"])
        for key,values in groups.items():output.setdefault(key,{"calibration_groups":0,"policy_groups":0})[name] = len(values)
    return output


def reliability(rows, truth, *, field="calibrated_distribution"):
    known = [(r,truth[r["sample_id"]]) for r in rows if truth[r["sample_id"]] is not None and r.get(field) is not None]
    bins = [{"lower":i/10,"upper":(i+1)/10,"count":0,"mean_confidence":None,"accuracy":None} for i in range(10)]
    if not known:return {"known_scored_windows":0,"nll":None,"multiclass_brier":None,"binary_brier":None,"reliability_bins":bins}
    p = np.asarray([r[field] for r,q in known]);y = np.asarray([q for r,q in known]);confidence = p.max(axis=1);correct = p.argmax(axis=1) == y
    for i,item in enumerate(bins):
        selected = (confidence >= i/10)&(confidence < (i+1)/10 if i < 9 else confidence <= 1)
        item["count"] = int(selected.sum())
        if selected.any():item.update(mean_confidence=float(confidence[selected].mean()),accuracy=float(correct[selected].mean()))
    return {"known_scored_windows":len(known),"nll":float(-np.log(np.maximum(p[np.arange(len(y)),y],np.finfo(float).tiny)).mean()),
        "multiclass_brier":float(np.mean(np.sum((p-np.eye(6)[y])**2,axis=1))),
        "binary_brier":float(np.mean(((1-p[:,0])-(y>0))**2)),"reliability_bins":bins}


def select_b_policy(probabilities,labels,*,group_ids,applicability_mask,calibration_artifact,requirements):
    """B requires five actual POLICY components for every claimed q state."""
    value=select_policy(probabilities,labels,group_ids=group_ids,applicability_mask=applicability_mask,
        protocol_sha256=PROTOCOL_SHA256,calibration_artifact=calibration_artifact,requirements=requirements)
    if any(value["support"]["groups_per_state"]["q"+str(q)]<POLICY_MIN_GROUPS_PER_STATE for q in range(6)):
        value.update(status="insufficient_support",reason="POLICY_requires_five_actual_components_per_q0_q5_state",rule=None,metrics=None)
    return value


def fit_matched_points(probabilities,labels,*,group_ids,applicability_mask,calibration_artifact):
    """Exact ceil(target*N) POLICY quantiles; never split a confidence tie."""
    targets=runtime.load_controls()["matched_operating_points"]["policy_coverage_targets"]
    _,requirements=runtime._requirements()
    base=select_b_policy(probabilities,labels,group_ids=group_ids,applicability_mask=applicability_mask,
        calibration_artifact=calibration_artifact,requirements={**requirements,"min_coverage":min(targets)})
    n=len(labels);result={}
    for target in targets:
        record=copy.deepcopy(base)
        if record["status"]=="selected":record.update(status="no_feasible_policy",reason="support_record_only_no_operational_rule")
        record.update(rule=None,metrics=None,requirements={**requirements,"min_coverage":target})
        status="unavailable_calibration"if calibration_artifact["status"]!="fitted"else"unavailable_support"if base["status"]=="insufficient_support"else"unavailable_exact_coverage"
        result[str(target)]={"schema_version":1,"kind":runtime.MATCHED_KIND,"protocol_sha256":PROTOCOL_SHA256,
            "controls_sha256":runtime.CONTROLS_SHA256,"partition":"policy","coverage_target":target,
            "target_count":runtime.target_count(target,n),"one_window_resolution":1/n,"deployable":False,
            "status":status,"reason":"no_exact_unsplit_quantile_meets_prespecified_constraints","support_record":record,"rule":None,"metrics":None}
    if calibration_artifact["status"]!="fitted"or base["status"]=="insufficient_support":return result
    p,available=calibration_tools._policy_scores(probabilities,np.asarray(applicability_mask,dtype=bool))
    q=np.asarray(labels);group=list(group_ids);eligible=np.asarray(applicability_mask,dtype=bool)
    confidence=np.full(n,np.nan);margin=np.full(n,np.nan);pred=np.full(n,-1,dtype=int);scores=np.full(n,np.nan)
    confidence[available]=p.max(axis=1);ordered=np.sort(p,axis=1);margin[available]=ordered[:,-1]-ordered[:,-2]
    pred[available]=p.argmax(axis=1);scores[available]=p[:,1:].sum(axis=1)
    best={str(t):None for t in targets}
    for target in targets:
        k=runtime.target_count(target,n)
        for m in calibration_tools.MARGIN_GRID:
            candidates=eligible&(margin>=m)
            if int(candidates.sum())<k:continue
            c=float(np.sort(confidence[candidates])[-k])
            accepted=candidates&(confidence>=c);count=int(accepted.sum())
            if count!=k:continue
            accepted_groups={g for g,a in zip(group,accepted)if a}
            if not count or len(accepted_groups)<requirements["min_accepted_groups"]:continue
            wrong=accepted&(pred!=q);errors=int(wrong.sum());risk=errors/count;coverage=count/n
            if risk>requirements["max_selective_risk"]+1e-12:continue
            binary=calibration_tools._attack_threshold(scores,q,accepted,requirements["max_fpr"])
            error_groups={g for g,w in zip(group,wrong)if w}
            metrics={"known_truth_windows":n,"accepted":count,"abstained":n-count,"accepted_groups":len(accepted_groups),
                "accepted_errors":errors,"coverage_known_truth":coverage,"empirical_selective_risk":risk,
                "accepted_accuracy_known_truth":1-risk,"correct_fraction_all_known_truth":(count-errors)/n,
                "groups_with_any_accepted_error":len(error_groups),"empirical_accepted_group_any_error_fraction":len(error_groups)/len(accepted_groups),"binary":binary}
            key=str(target);objective=(-risk,-binary["fpr"],c,m)
            if best[key]is None or objective>best[key]:
                best[key]=objective;result[key].update(status="selected",reason="POLICY_exact_unsplit_quantile_under_parent_burden_and_group_constraints",
                    rule={"min_confidence":c,"min_margin":float(m),"attack_threshold":binary["threshold"]},metrics=copy.deepcopy(metrics))
    for target,item in result.items():runtime.validate_matched_point(item,calibration_artifact,float(target))
    return result


def fit(index_path,index_sha256,output,*,actions=None):
    """Never opens TEST. No replacement fit for missing normal/all-state support."""
    if actions is not None:raise ValueError("reserve defender context in the four-part cohort; unreserved overrides forbidden")
    pins = _source_pins();protected._check_output(output)
    index = cohort.load_index(index_path,index_sha256)
    train = cohort.load_partition(index,"train",labels=False,for_fit=True)
    prepared = _prepared(train,actions)  # BEFORE supervised oracle body access.
    labeled = cohort.load_partition_truth(index,"train");truth = labeled["truth"]
    train.update(labeled)
    protocol = features.load_protocol()
    report = {"schema_version":1,"kind":"enterprise_entity_r08b_training_manifest","status":"refused_insufficient_train_support",
        "protocol_sha256":PROTOCOL_SHA256,"cohort_index_sha256":index_sha256,"test_bodies_opened":False,"test_evaluated":False,
        "controls_sha256":runtime.CONTROLS_SHA256,
        "software_fixture":False,"source_sha256_utf8_lf":pins,"feature_schema_id":features.FEATURE_SCHEMA_ID,
        "packages":_packages(),
        "partition_provenance":{"train":train["provenance"]},"train_observed_entity_samples":len(prepared),
        "train_unknown_truth":sum(truth[r["sample_id"]] is None for r in prepared),"features_constructed_before_train_oracle":True,
        "known_oracle_truth_not_erased_for_observability":True,
        "all_admitted_entity_samples_retained":True,
        "unadmitted_acquisition_inventory":{"status":"separate_pinned_operator_inventory_required","failed_or_pending_count":None},
        "scope":"Conditional single-platform controlled-episode source replay; no production claim."}
    out = protected._new_output(output)
    if not prepared:report["reason"] = "no_admitted_train_entity_samples";return _write_manifest(out,report)
    preprocessing = features.fit_preprocessing(prepared,[truth[r["sample_id"]] for r in prepared],provenance={
        "cohort_index_sha256":index_sha256,**_inventory_pins(train),"train":train["provenance"]})
    report["preprocessing_sha256"] = protected._json_file(out/"train-preprocessing.json",preprocessing)
    classifiers = {};ood = {};report["classifier_support"] = {}
    for name in runtime.CLASSIFIERS:
        transformed = features.transform(prepared,preprocessing,action=name == "corrected_action",legacy=name == "legacy")
        usable = [r for r in transformed if r["model_features"] is not None and r["model_applicable"] and truth[r["sample_id"]] is not None]
        labels = [truth[r["sample_id"]] for r in usable]
        support = {"q"+str(q):labels.count(q) for q in range(6)};report["classifier_support"][name] = support
        if len(usable) < 12 or set(labels) != set(range(6)):
            report["reason"] = "normal_profile_or_six_state_train_support_unavailable:"+name
            return _write_manifest(out,report)
        try:classifiers[name] = runtime.fit_classifier(usable,labels,classifier=name)
        except ValueError as error:
            report["reason"] = "classifier_refused:"+str(error);return _write_manifest(out,report)
        ood[name] = runtime.fit_ood(usable,classifiers[name],runtime.classifier_names(name))
    # Weighting is derived from the actual action-aware fitted TRAIN subset.
    action_rows = features.transform(prepared,preprocessing,action=True)
    action_labels = [truth[r["sample_id"]] for r in action_rows if r["model_applicable"] and truth[r["sample_id"]] is not None]
    counts = np.bincount(action_labels,minlength=6);weights = len(action_labels)/(6*counts)
    reference = runtime.numeric_memory.reference_prior_from_weighted_masses(counts,weights)
    streams,ties = _memory_streams(prepared,truth,train["label_details"],train["entries"])
    memory_provenance={"cohort_index_sha256":index_sha256,**_inventory_pins(train),
        "dependence":_memory_dependence_provenance(prepared,train["entries"])}
    memory = runtime.fit_memory(streams,classifier_pin=runtime.classifier_sha256(classifiers["corrected_action"],runtime.classifier_names("corrected_action")),
        reference_prior=reference,provenance=memory_provenance)
    no_action_rows=features.transform(prepared,preprocessing,action=False)
    no_action_labels=[truth[r["sample_id"]]for r in no_action_rows if r["model_applicable"]and truth[r["sample_id"]]is not None]
    no_action_counts=np.bincount(no_action_labels,minlength=6)
    no_action_reference=runtime.numeric_memory.reference_prior_from_weighted_masses(no_action_counts,len(no_action_labels)/(6*no_action_counts))
    no_action_memory=runtime.fit_memory(streams,classifier_pin=runtime.classifier_sha256(classifiers["corrected_no_action"],runtime.classifier_names("corrected_no_action")),
        reference_prior=no_action_reference,provenance=memory_provenance)
    report["memory_equal_receipt_groups"] = ties;report["memory"] = memory
    empty = {"calibration":None,"policy":None,"status":"unavailable_or_unselected"}
    action_diagnostic=runtime.empty_action_diagnostic()
    action_only=runtime.action_only_features(prepared,preprocessing)
    action_known=[r for r in action_only if r["entity_resolved"]and truth[r["sample_id"]]is not None]
    action_support=[truth[r["sample_id"]]for r in action_known]
    action_diagnostic["train_support"]={str(q):action_support.count(q)for q in range(6)}
    variation={tuple(r["model_features"][n]for n in runtime.ACTION_ONLY_NAMES)for r in action_known}
    if (len(action_known)>=12 and set(action_support)==set(range(6)) and len(variation)>1
            and any(r["action_diagnostics"].get("ledger_available",False)for r in action_known)):
        action_diagnostic["classifier"]=runtime.fit_classifier(action_known,action_support,classifier=runtime.ACTION_ONLY)
        action_diagnostic["ood"]=runtime.fit_ood(action_known,action_diagnostic["classifier"],runtime.ACTION_ONLY_NAMES)
        action_diagnostic["reason"]="action_only_classifier_fitted_awaiting_independent_calibration_and_policy"
    bundle = {"schema_version":1,"kind":runtime.KIND,"protocol_sha256":PROTOCOL_SHA256,"feature_schema_id":features.FEATURE_SCHEMA_ID,
        "preprocessing":preprocessing,"classifiers":classifiers,"ood":ood,"memory":memory,
        "variants":{v:copy.deepcopy(empty) for v in VARIANTS},"quality_support":{},"diagnostics":{runtime.ACTION_ONLY:action_diagnostic},
        "supplemental":runtime.empty_supplemental(no_action_memory),
        "provenance":{"cohort_index_sha256":index_sha256,"train":train["provenance"],**_inventory_pins(train)},"software_fixture":False}
    calibration = cohort.load_partition(index,"calibration",labels=False,for_fit=True)
    policy = cohort.load_partition(index,"policy",labels=False,for_fit=True)
    # Scores exist independently of the CAL/POLICY labels; preprocessing is frozen.
    cal_scores = {v:_scores(calibration,bundle,v,actions=actions) for v in SCORED_VARIANTS}
    policy_scores = {v:_scores(policy,bundle,v,actions=actions) for v in SCORED_VARIANTS}
    calibration.update(cohort.load_partition_truth(index,"calibration"));policy.update(cohort.load_partition_truth(index,"policy"))
    report["partition_provenance"].update(calibration=calibration["provenance"],policy=policy["provenance"])
    cal_req,policy_req = runtime._requirements();report["variants"] = {};report["diagnostics"]={}
    for variant in SCORED_VARIANTS:
        scored = cal_scores[variant];known = [(r,calibration["truth"][r["sample_id"]]) for r in scored
            if r["final_uncalibrated_distribution"] is not None and calibration["truth"][r["sample_id"]] is not None]
        item = runtime.configuration(bundle,variant)
        if known:
            item["calibration"] = fit_temperature(runtime.final_logits([r["final_uncalibrated_distribution"] for r,q in known]),
                [q for r,q in known],group_ids=[r["independent_group"] for r,q in known],protocol_sha256=PROTOCOL_SHA256,requirements=cal_req)
            item["calibration"]["score_source_sha256"] = runtime.score_source_sha256(bundle,variant)
        support = _quality_support(scored,policy_scores[variant],calibration["truth"],policy["truth"]);bundle["quality_support"][variant] = support
        policy_known = [(r,policy["truth"][r["sample_id"]]) for r in policy_scores[variant] if policy["truth"][r["sample_id"]] is not None]
        if policy_known and item["calibration"] is not None:
            values = [];applicable = []
            for row,q in policy_known:
                p = row["final_uncalibrated_distribution"]
                value = apply_temperature(runtime.final_logits([p]),item["calibration"],protocol_sha256=PROTOCOL_SHA256)[0].tolist() if p is not None and item["calibration"]["status"] == "fitted" else None
                quality = support.get(row["quality_stratum"],{})
                values.append(value);applicable.append(bool(row["model_applicable"] and value is not None and
                    all(quality.get(n,0) >= 5 for n in ("calibration_groups","policy_groups"))))
            item["policy"] = select_b_policy(values,[q for r,q in policy_known],group_ids=[r["independent_group"] for r,q in policy_known],
                applicability_mask=applicable,calibration_artifact=item["calibration"],requirements=policy_req)
            bundle["supplemental"]["operating_points"][variant]=fit_matched_points(values,[q for r,q in policy_known],
                group_ids=[r["independent_group"]for r,q in policy_known],applicability_mask=applicable,calibration_artifact=item["calibration"])
        if item["calibration"] is not None and item["calibration"]["status"] == "fitted" and item["policy"] is not None and item["policy"]["status"] == "selected":
            item["status"] = "selected_research_candidate"
            if variant==runtime.ACTION_ONLY:item["reason"]="action_only_candidate_with_separate_final_calibration_and_policy"
        target=report["diagnostics"]if variant==runtime.ACTION_ONLY else report.setdefault("supplemental_variants",{})if variant==runtime.NO_ACTION_MEMORY else report["variants"]
        public_item={k:copy.deepcopy(item[k])for k in ("status","calibration","policy")}
        if variant==runtime.ACTION_ONLY:public_item.update(reason=item["reason"],train_support=item["train_support"])
        target[variant] = {**public_item,"calibration_observed":len(scored),"calibration_known_scored":len(known),
            "calibration_unknown_truth":sum(calibration["truth"][r["sample_id"]] is None for r in scored),
            "policy_observed":len(policy_scores[variant]),"policy_known":len(policy_known),"quality_support":support,
            "calibration_raw_reliability":reliability(scored,calibration["truth"],field="final_uncalibrated_distribution")}
        cal_rows=[]
        for row in scored:
            value=row["final_uncalibrated_distribution"]
            p=apply_temperature(runtime.final_logits([value]),item["calibration"],protocol_sha256=PROTOCOL_SHA256)[0].tolist() if value is not None and item["calibration"] is not None and item["calibration"]["status"] == "fitted" else None
            cal_rows.append({**row,"calibrated_distribution":p})
        target[variant]["calibration_fitted_reliability"] = reliability(cal_rows,calibration["truth"])
        target[variant]["calibration_fitted_reliability_is_independent_test"] = False
        target[variant]["matched_POLICY_operating_points"]=copy.deepcopy(bundle["supplemental"]["operating_points"][variant])
    report["shared_raw_policy_diagnostic"]="Same parent raw FINAL temperature and fixed raw POLICY thresholds applied to each matched final score; transferred calibration is not an individual calibration claim."
    runtime.validate_bundle(bundle);_check_sources(pins)
    # Exclusive model write preserves a concrete frozen byte artifact.
    with (out/"models.joblib").open("xb") as stream:joblib.dump(bundle,stream);stream.flush();protected.os.fsync(stream.fileno())
    report.update(status="research_candidate_fitted_not_tested_or_deployed",models_sha256=protected.sha((out/"models.joblib").read_bytes()))
    return _write_manifest(out,report)


def _session_key(row):
    return tuple(row.get(k)for k in("public_entity_id","server_session_id","target_scope_id","reference_clock_id","run_start_epoch"))


def _session_role_records(session_roles,predictions):
    if session_roles is None:return []
    from receipt_oracle_r08b import ReviewedSessionRoles
    if type(session_roles)is not ReviewedSessionRoles:raise ValueError("typed independently reviewed full-session designation required")
    records=session_roles.records
    if len({_session_key(row)for row in records})!=len(records):raise ValueError("unique full observable session designation required")
    observed=[sample for row in records for sample in row["observed_sample_ids"]]
    unresolved=session_roles.to_dict()["unresolved_sample_ids"]
    if (len(observed)!=len(set(observed))or len(unresolved)!=len(set(unresolved))
            or set(observed)&set(unresolved)or set(observed)|set(unresolved)!={row["sample_id"]for row in predictions}):
        raise ValueError("full-session designation belongs to another observed sample inventory")
    return records


def decision_metrics(predictions,truth,*,session_roles=None):
    samples=[r["sample_id"]for r in predictions]
    if len(set(samples))!=len(samples)or any(sample not in truth for sample in samples):raise ValueError("complete unique scored sample/label inventory required")
    if any(truth[s]is not None and(type(truth[s])is not int or not 0<=truth[s]<6)for s in samples):raise ValueError("integer q0-q5 or unknown truth required")
    known = [(r,truth[r["sample_id"]]) for r in predictions if truth[r["sample_id"]] is not None]
    matrix = np.zeros((6,7),dtype=int);y=[];pred=[]
    for row,q in known:
        value = row["decision"]["predicted_state"];value = 6 if value is None else value
        matrix[q,value]+=1;y.append(q);pred.append(value)
    if known:p,r,f,support = precision_recall_fscore_support(y,pred,labels=range(6),zero_division=0)
    else:p,r,f,support = np.zeros(6),np.zeros(6),np.zeros(6),np.zeros(6,dtype=int)
    accepted = [(r,q) for r,q in known if r["decision"]["predicted_state"] is not None]
    normal = sum(q == 0 for r,q in known);attacks = len(known)-normal
    fp = sum(q == 0 and row["decision"]["attack_detected"] for row,q in known);tp = sum(q > 0 and row["decision"]["attack_detected"] for row,q in known)
    sessions = defaultdict(list)
    for row in predictions:
        sessions[_session_key(row)].append((row,truth[row["sample_id"]]))
    role_records=_session_role_records(session_roles,predictions)
    roles={_session_key(row):row["role"]for row in role_records}
    observable_session_keys={key for key in set(sessions)|set(roles)if all(value is not None for value in key)}
    benign_keys=[key for key,role in roles.items()if role=="confirmed_benign"]
    benign_sessions=[sessions.get(key,[])for key in benign_keys]
    if any(q is not None and q!=0 for values in benign_sessions for row,q in values):
        raise ValueError("full-session benign designation contradicts known attack truth")
    def episodes(values):
        alerts=defaultdict(list)
        for row in values:
            if row["decision"]["attack_detected"]:
                instant=row.get("model_asof_s")
                if type(instant)not in(int,float)or not np.isfinite(instant):return None
                key=_session_key(row)
                alerts[key].append(instant)
        count=0
        for instants in alerts.values():
            previous=None
            for instant in sorted(instants):
                if previous is None or instant-previous>30.:count+=1
                previous=instant
        return count
    benign_with_alert=sum(any(r["decision"]["attack_detected"]for r,q in v)for v in benign_sessions)
    benign_accepted=sum(any(r["decision"]["predicted_state"]is not None for r,q in v)for v in benign_sessions)
    raw_active = sum(q == 0 and row["raw_distribution"] is not None and np.argmax(row["raw_distribution"]) > 0 for row,q in known)
    strata={}
    for quality in sorted({r.get("quality_stratum","not_reported") for r in predictions}):
        selected=[r for r in predictions if r.get("quality_stratum","not_reported")==quality]
        known_rows=[r for r in selected if truth[r["sample_id"]] is not None]
        strata[quality]={"observed":len(selected),"known_truth":len(known_rows),
            "accepted_known":sum(r["decision"]["predicted_state"] is not None for r in known_rows),
            "per_state_support":[sum(truth[r["sample_id"]]==q for r in known_rows)for q in range(6)],"reliability":reliability(selected,truth)}
    stages={}
    if not predictions or not all("rule_votes"in r for r in predictions):
        for name,field in(("raw_classifier_argmax","raw_distribution"),("final_uncalibrated_argmax","final_uncalibrated_distribution"),("calibrated_argmax","calibrated_distribution")):
            values=[6 if row.get(field)is None else int(np.argmax(row[field]))for row,q in known]
            if known:
                _,_,f1,_=precision_recall_fscore_support([q for row,q in known],values,labels=range(6),zero_division=0)
                correct=sum(v==q for v,(_,q)in zip(values,known))
            else:f1=[];correct=0
            stages[name]={"status":"secondary_descriptive","known_truth":len(known),"scored_known":sum(v!=6 for v in values),
                "correct_all_known_fraction":correct/len(known)if known else None,"macro_f1_missing_as_miss":float(np.mean(f1))if known else None}
    patterns=Counter(tuple(sorted(set(row["decision"].get("reasons",[]))))for row in predictions if row["decision"]["predicted_state"]is None)
    reason_counts=Counter(reason for pattern,count in patterns.items()for reason in pattern for _ in range(count))
    ood="train_neighbour_distance_outside_prespecified_boundary"
    ood_overlap=Counter(reason for pattern,count in patterns.items()if ood in pattern for reason in pattern if reason!=ood for _ in range(count))
    refusal={"all_observed_reason_counts":dict(reason_counts),"exclusive_reason_counts":{p[0]:n for p,n in patterns.items()if len(p)==1},
        "overlap_patterns":[{"reasons":list(p),"windows":n}for p,n in sorted(patterns.items())],
        "ood":{"refused_windows":reason_counts[ood],"ood_only":patterns.get((ood,),0),
            "ood_with_other_refusals":reason_counts[ood]-patterns.get((ood,),0),"cooccurring_reason_counts":dict(ood_overlap)}}
    accepted_all=sum(r["decision"]["predicted_state"]is not None for r in predictions)
    return {"observed_entity_samples":len(predictions),"known_truth":len(known),"unknown_truth":len(predictions)-len(known),
        "accepted_all_observed":accepted_all,"coverage_all_observed":accepted_all/len(predictions)if predictions else None,
        "unknown_truth_alerts":sum(truth[r["sample_id"]]is None and r["decision"]["attack_detected"]for r in predictions),
        "accepted_known":len(accepted),"coverage_known":len(accepted)/len(known) if known else None,
        "all_known_correct_fraction":sum(row["decision"]["predicted_state"] == q for row,q in known)/len(known) if known else None,
        "accepted_accuracy":sum(row["decision"]["predicted_state"] == q for row,q in accepted)/len(accepted) if accepted else None,
        "macro_f1_abstention_as_miss":float(np.mean(f)) if known else None,"state_confusion_matrix_6x7":matrix.tolist(),
        "per_state":[{"q":q,"precision":float(p[q]),"recall":float(r[q]),"f1":float(f[q]),"support":int(support[q])} for q in range(6)],
        "binary":{"tp":tp,"fn":attacks-tp,"fp":fp,"tn":normal-fp,"recall":tp/attacks if attacks else None,"fpr":fp/normal if normal else None},
        "model_before_evidence_diagnostics":stages,"refusal_breakdown":refusal,
        "normal_burden":{"known_normal_windows":normal,"raw_active_labels":raw_active,"accepted_false_alerts":fp,
            "controlled_benign_sessions":len(benign_sessions),"sessions_with_false_alert":benign_with_alert,
            "confirmed_benign_session_false_alert_fraction":benign_with_alert/len(benign_sessions)if benign_sessions else None,
            "confirmed_benign_sessions_with_any_accepted_decision":benign_accepted,
            "confirmed_benign_session_coverage":benign_accepted/len(benign_sessions)if benign_sessions else None,
            "confirmed_benign_all_refusal_sessions":len(benign_sessions)-benign_accepted,
            "confirmed_benign_zero_observation_sessions":sum(not rows for rows in benign_sessions),
            "all_observable_sessions":len(observable_session_keys),
            "unresolved_public_session_observations":sum(len(values)for key,values in sessions.items()if key not in observable_session_keys),
            "independently_designated_sessions":sum(role!="unknown"for role in roles.values()),
            "confirmed_non_benign_sessions":sum(role=="non_benign"for role in roles.values()),
            "confirmed_non_benign_zero_observation_sessions":sum(role=="non_benign"and not sessions.get(key)for key,role in roles.items()),
            "session_designation_status":"independently_reviewed_full_session_roles"if any(v!="unknown"for v in roles.values()) else"unavailable_independent_full_session_designation",
            "sessions_with_unknown_designation":sum(roles.get(key,"unknown")=="unknown"for key in observable_session_keys),
            "all_accepted_operational_alert_decisions":sum(r["decision"]["attack_detected"]for r in predictions),
            "all_operational_alert_episodes":episodes(predictions),
            "false_alert_episodes_confirmed_benign_sessions":episodes([r for v in benign_sessions for r,q in v]),
            "alert_episode_gap_s":30.,"recorded_observation_hours":None,"operational_alert_episodes_per_recorded_hour":None,
            "recorded_hour_status":"independent_reference_acquisition_intervals_not_admitted",
            "sessions_with_unknown_truth":sum(any(q is None for r,q in sessions.get(key,[]))for key in observable_session_keys),
            "complete_host_hour_exposure":None},"reliability":reliability(predictions,truth),"quality_and_sparse_strata":strata}


def _bootstrap(predictions,truth,*,session_roles=None):
    """Exactly two revision-2 endpoints; all other results are descriptive."""
    runtime.load_controls()
    rng = np.random.default_rng(20261105)
    role_records=_session_role_records(session_roles,predictions[VARIANTS[0]])
    if any(not isinstance(row.get("independent_group"),str)or not row["independent_group"]for row in role_records):
        raise ValueError("audited actual component required for full-session bootstrap denominator")
    groups = sorted({r["independent_group"] for r in predictions[VARIANTS[0]]}|{r["independent_group"]for r in role_records})
    result=[]
    if not groups:return []
    draws=rng.multinomial(len(groups),[1/len(groups)]*len(groups),size=5000)
    common={"resamples":5000,"paired_campaign_components":len(groups),"interval_level":.975,"familywise_alpha":.05,
        "bonferroni_family_size":2,"scope":"conditional on one shared platform; not company-level independence"}
    first=(VARIANTS[1],VARIANTS[0]);vectors={};coverages={};choices={}
    for variant in first:
        rows=predictions[variant];known=[r for r in rows if truth[r["sample_id"]]is not None]
        choices[variant]=bool(rows)and all(r["matched_operating_points"]["0.7"]["POLICY_choice_selected"]for r in rows)
        coverages[variant]=sum(r["matched_operating_points"]["0.7"]["decision"]["predicted_state"]is not None for r in known)/len(known)if known else None
        sessions=defaultdict(list)
        for row in rows:
            session=_session_key(row)
            sessions[session].append(row)
        counts={g:[0,0]for g in groups}
        for record in role_records:
            if record["role"]=="confirmed_benign":
                observations=sessions.get(_session_key(record),[])
                if any(truth[r["sample_id"]]is not None and truth[r["sample_id"]]!=0 for r in observations):
                    raise ValueError("full-session benign designation contradicts known attack truth")
                group=record["independent_group"];counts[group][0]+=1
                counts[group][1]+=any(r["matched_operating_points"]["0.7"]["decision"]["attack_detected"]for r in observations)
        vectors[variant]=np.asarray([counts[g]for g in groups],dtype=int)
    coverage_condition=(all(choices.values())and all(c is not None and c>=.7 for c in coverages.values())
        and abs(coverages[first[0]]-coverages[first[1]])<=.02 and bool(role_records)
        and all(vectors[v][:,0].sum()>0 for v in first))
    claim_refusals=[]
    if not all(choices.values()):claim_refusals.append("matched_POLICY_point_unavailable")
    if any(c is None or c<.7 for c in coverages.values()):claim_refusals.append("TEST_window_coverage_below_point_seven")
    if all(c is not None for c in coverages.values())and abs(coverages[first[0]]-coverages[first[1]])>.02:
        claim_refusals.append("TEST_window_coverage_difference_above_point_zero_two")
    if not role_records or any(vectors[v][:,0].sum()==0 for v in first):
        claim_refusals.append("independently_confirmed_full_benign_session_denominator_unavailable")
    valid=np.ones(5000,dtype=bool);differences=[];estimates=[]
    for variant,sign in((first[0],1.),(first[1],-1.)):
        counts=draws@vectors[variant];valid &= counts[:,0]>0
        differences.append(sign*np.divide(counts[:,1],counts[:,0],out=np.zeros(5000),where=counts[:,0]>0))
        total=vectors[variant].sum(axis=0);estimates.append(sign*total[1]/total[0]if total[0]else None)
    if not all(choices.values()):valid[:]=False
    values=(differences[0]+differences[1])[valid]
    interval=np.quantile(values,[.0125,.9875]).tolist()if len(values)else None
    result.append({**common,"contrast_number":1,"contrast":list(first),"endpoint":"confirmed_benign_session_false_alert_fraction",
        "direction":"lower","operating_point":"POLICY_diagnostic_exact_target_0.7","TEST_known_window_coverage":coverages,
        "POLICY_choices_available":choices,"confirmatory_claim_permitted":coverage_condition,
        "status":"confirmatory_eligible"if coverage_condition else"descriptive_only_confirmatory_condition_failed",
        "confirmatory_refusal_reasons":claim_refusals,
        "point_estimate":sum(estimates)if all(v is not None for v in estimates)else None,
        "successful":len(values),"failed":int((~valid).sum()),"difference_interval":interval,
        "prespecified_direction_supported":bool(coverage_condition and interval is not None and interval[1]<0),
        "confirmed_benign_session_support":{v:int(vectors[v][:,0].sum())for v in first},
        "session_designation_status":"independently_reviewed_full_session_roles"if any(r["role"]!="unknown"for r in role_records) else"unavailable_independent_full_session_designation",
        "failed_resample_rule":"missing known-benign-session denominator or unavailable POLICY point; never substitute zero risk"})
    matrices={};base_matrices={}
    for variant in(VARIANTS[1],VARIANTS[2]):
        per_group=[]
        for group in groups:
            matrix=np.zeros((6,7),dtype=int)
            for row in predictions[variant]:
                q=truth[row["sample_id"]]
                if row["independent_group"] == group and q is not None:
                    pred=row["decision"]["predicted_state"];matrix[q,6 if pred is None else pred]+=1
            per_group.append(matrix.reshape(-1))
        base_matrices[variant]=np.asarray(per_group).sum(axis=0).reshape(6,7)
        matrices[variant]=(draws@np.asarray(per_group)).reshape(5000,6,7)
    differences=[];valid=np.ones(5000,dtype=bool)
    for name,sign in((VARIANTS[2],1.),(VARIANTS[1],-1.)):
        matrix=matrices[name];tp=np.diagonal(matrix[:,:,:6],axis1=1,axis2=2)
        denominator=matrix.sum(axis=2)+matrix[:,:,:6].sum(axis=1)
        f=np.divide(2*tp,denominator,out=np.zeros_like(tp,dtype=float),where=denominator>0).mean(axis=1)
        differences.append(sign*f);valid &= matrix.sum(axis=(1,2))>0
    values=(differences[0]+differences[1])[valid];interval=np.quantile(values,[.0125,.9875]).tolist()if len(values)else None
    def macro(matrix):
        denominator=matrix.sum(axis=1)+matrix[:,:6].sum(axis=0)
        return float(np.divide(2*np.diag(matrix[:,:6]),denominator,out=np.zeros(6),where=denominator>0).mean())if matrix.sum()else None
    a,b=macro(base_matrices[VARIANTS[2]]),macro(base_matrices[VARIANTS[1]])
    result.append({**common,"contrast_number":2,"contrast":[VARIANTS[2],VARIANTS[1]],"endpoint":"macro_f1_abstention_as_miss","direction":"higher",
        "operating_point":"own_independently_selected_parent_operational_POLICY","successful":len(values),"failed":int((~valid).sum()),"difference_interval":interval,
        "point_estimate":a-b if a is not None and b is not None else None,
        "prespecified_direction_supported":bool(interval is not None and interval[0]>0),
        "absent_class_convention":"all six fixed labels, absent class F1 zero; no-known-truth resamples fail"})
    return result


def score_test(index_path,index_sha256,model_path,model_sha256,manifest_path,manifest_sha256,output,*,actions=None):
    if actions is not None:raise ValueError("reserve defender context before fitting; unreserved TEST overrides forbidden")
    pins = _source_pins();protected._check_output(output)
    index = cohort.load_index(index_path,index_sha256)
    manifest = protected.strict_json(protected._read(manifest_path,manifest_sha256,32*1024*1024))
    if (manifest.get("kind") != "enterprise_entity_r08b_training_manifest" or manifest.get("cohort_index_sha256") != index_sha256
            or manifest.get("protocol_sha256") != PROTOCOL_SHA256 or manifest.get("source_sha256_utf8_lf") != pins
            or manifest.get("packages") != _packages()
            or manifest.get("controls_sha256") != runtime.CONTROLS_SHA256
            or manifest.get("models_sha256") != model_sha256 or manifest.get("test_bodies_opened") is not False):
        raise ValueError("matching pinned candidate/source manifest required before TEST source access")
    # Deserialize exactly verified bytes, never reopen a path after hash check.
    bundle = joblib.load(io.BytesIO(protected._read(model_path,model_sha256,128*1024*1024)))
    runtime.validate_bundle(bundle)
    if bundle["provenance"].get("cohort_index_sha256") != index_sha256:
        raise ValueError("model belongs to another independently reserved cohort")
    test = cohort.load_partition(index,"test",labels=False)
    resolved_actions=cohort.resolve_actions(test)
    predictions = {v:[] for v in SCORED_VARIANTS+("rules_only",)};sensitivity = {v:[] for v in SCORED_VARIANTS}
    out = protected._new_output(output)
    for batch,entry,group in zip(test["admitted"],test["entries"],_groups(test)):
        ledger = _entry_action(test,entry,resolved_actions)
        for variant in SCORED_VARIANTS:
            result = runtime.evaluate_batch(batch,bundle,variant=variant,action_admission=ledger)
            rows = [{**r,"independent_group":group} for r in result["results"]];predictions[variant].extend(rows)
            # The same saved scores/policy, only an extra prespecified n>=3
            # acceptance restriction. No refit or TEST threshold selection.
            for row in rows:
                value=copy.deepcopy(row)
                if len(value["event_ids"]) < 3:
                    value["decision"].update(decision="abstain",predicted_state=None,attack_detected=False)
                    value["decision"]["reasons"] = sorted(set(value["decision"]["reasons"]+["prespecified_n3_sensitivity_restriction"]))
                sensitivity[variant].append(value)
        predictions["rules_only"].extend({**r,"independent_group":group}for r in runtime.rules_only(batch)["results"])
    _check_sources(pins)
    seal = cohort.seal_predictions(index,(out/"predictions-before-labels.json").absolute(),predictions,candidate_manifest_sha256=manifest_sha256)
    protected._json_file(out/"sparse-sensitivity-before-labels.json",sensitivity)
    _check_sources(pins)
    labeled = cohort.load_partition_truth(index,"test",prediction_seal=seal)
    session_roles=labeled.get("session_roles")
    report = {"schema_version":1,"kind":"enterprise_entity_r08b_heldout_replay","protocol_sha256":PROTOCOL_SHA256,
        "cohort_index_sha256":index_sha256,"models_sha256":model_sha256,"training_manifest_sha256":manifest_sha256,
        "controls_sha256":runtime.CONTROLS_SHA256,
        "predictions_before_labels_sha256":seal.sha256,"predictions_written_before_test_oracle_opened":True,
        "variants":{v:decision_metrics(predictions[v],labeled["truth"],session_roles=session_roles) for v in VARIANTS},
        "supplemental_variants":{runtime.NO_ACTION_MEMORY:decision_metrics(predictions[runtime.NO_ACTION_MEMORY],labeled["truth"],session_roles=session_roles)},
        "diagnostics":{v:decision_metrics(predictions[v],labeled["truth"],session_roles=session_roles)for v in (runtime.ACTION_ONLY,"rules_only")},
        "prespecified_sparse_sensitivity":{v:decision_metrics(rows,labeled["truth"],session_roles=session_roles) for v,rows in sensitivity.items()},
        "paired_primary_contrasts":_bootstrap(predictions,labeled["truth"],session_roles=session_roles),"source_sha256_utf8_lf":pins,
        "provenance":test["provenance"],"software_fixture":False,
        "known_oracle_truth_not_erased_for_observability":True,
        "full_session_roles_after_prediction_seal":None if session_roles is None else session_roles.to_dict(),
        "unadmitted_acquisition_inventory":{"status":"separate_pinned_operator_inventory_required","failed_or_pending_count":None},
        "true_transition_and_detection_delay":{"status":"not_computed","reason":"independently_reviewed_phase_entry_and_end_timeline_not_exposed_by_label_join",
            "zero_observation_true_phases_must_not_be_dropped":True,"live_inference_latency_measured":False},
        "limits":["Controlled entity/session phase, not physical-agent identity or production transfer.",
            "Original proof-availability replay, not measured live decision latency.",
            "Unobserved whole behaviour, no complete healthy-idle or host-hour exposure claim."]}
    report["matched_POLICY_points_applied_to_TEST"]={}
    report["same_raw_temperature_and_POLICY_threshold_diagnostic"]={}
    for variant in SCORED_VARIANTS:
        rows=predictions[variant]
        report["matched_POLICY_points_applied_to_TEST"][variant]={target:decision_metrics([
            {**r,"decision":r["matched_operating_points"][target]["decision"]}for r in rows],labeled["truth"],session_roles=session_roles)
            for target in (str(t)for t in runtime.load_controls()["matched_operating_points"]["policy_coverage_targets"])}
        if variant!=runtime.ACTION_ONLY:
            report["same_raw_temperature_and_POLICY_threshold_diagnostic"][variant]=decision_metrics([
                {**r,"decision":r["shared_raw_policy_diagnostic"]["decision"]}for r in rows],labeled["truth"],session_roles=session_roles)
    _check_sources(pins);protected._json_file(out/"report.json",report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest="command",required=True)
    for command in ("fit","score-test"):
        item=sub.add_parser(command)
        for name in ("index","index-sha256","output"):item.add_argument("--"+name,required=True)
        if command == "score-test":
            for name in ("model","model-sha256","manifest","manifest-sha256"):item.add_argument("--"+name,required=True)
    args=parser.parse_args()
    result=fit(args.index,args.index_sha256,args.output) if args.command == "fit" else score_test(args.index,args.index_sha256,args.model,args.model_sha256,args.manifest,args.manifest_sha256,args.output)
    print(json.dumps(result,indent=2,allow_nan=False))


if __name__ == "__main__":main()
