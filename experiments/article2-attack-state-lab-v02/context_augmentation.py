"""Deterministic source-context interventions confined to training families.

These are correlated views of the original training data, not independent
observations. Source metadata must not be a substitute for attack behavior:
the same observed behavior is exposed under missing and trusted contexts.
"""
from copy import deepcopy
from r07_features import SOURCE_TRUST_FEATURES
from source_trust import aggregate_source_context

CONTEXT_VARIANTS={
    "missing_context":None,
    "trusted_approved_in_scope":{
        "identity_verified":True,"allowlisted":True,"corporate_vpn":True,
        "managed_device":True,"approved_ticket_active":True,"scope_match":True,
        "window_valid":True,"principal_type":"tester"},
    "trusted_in_scope_without_ticket":{
        "identity_verified":True,"allowlisted":True,"corporate_vpn":True,
        "managed_device":True,"approved_ticket_active":False,"scope_match":True,
        "window_valid":True,"principal_type":"service"},
}
FORBIDDEN_FEATURES={"scenario","state_label","attack_binary","behavior_label",
                    "behavior_labels","attack_id","attack_ids","ground_truth","q_true"}


def augment_training_context(rows,*,training_family_ids,validation_family_ids=(),test_family_ids=()):
    """Return original + fixed context views with explicit split provenance.

    Family IDs are retained: every copied window stays in its original TRAIN
    family and every window within a variant receives the same intervention.
    Transitions must be estimated separately from original train rows.
    """
    train=set(training_family_ids);validation=set(validation_family_ids);test=set(test_family_ids)
    if train & validation or train & test or validation & test:
        raise ValueError("family sets overlap")
    actual={record["family_id"] for record,features in rows}
    if actual != train:
        raise ValueError("augmentation accepts the complete training split only")
    if any(FORBIDDEN_FEATURES.intersection(features) for record,features in rows):
        raise ValueError("ground-truth labels are forbidden in augmentation features")
    result=deepcopy(rows)
    for name,context in CONTEXT_VARIANTS.items():
        for original,features in rows:
            record=deepcopy(original);augmented=deepcopy(features)
            record["context_augmentation_variant"]=name
            for event in record["events"]:
                if context is None:
                    event.pop("source_context",None)
                    event["source_context_present"]=False
                else:
                    event["source_context"]=dict(context)
                    event["source_context_present"]=True
            context_features=aggregate_source_context(record["events"])
            for key in SOURCE_TRUST_FEATURES:
                augmented[key]=float(context_features[key])
            # The anomaly score belongs to the newly fitted benign profile.
            augmented.pop("anomaly_score",None)
            result.append((record,augmented))
    return result,{
        "enabled":True,"policy_id":"train-source-context-interventions-v1",
        "variants":["original"]+list(CONTEXT_VARIANTS),
        "original_training_rows":len(rows),"augmented_training_rows":len(result),
        "original_training_families":len(train),"training_family_ids":sorted(train),
        "validation_rows_augmented":0,"test_rows_augmented":0,
        "fit_boundary":"original TRAIN families only; labels retained; validation/test never used for fit",
        "transition_fit":"original train sequences only",
        "independence":"context variants are correlated views, not new independent samples",
        "selection_provenance":"fixed interventions designed after exploratory context stress diagnostics; no search on test labels",
        "limitation":"synthetic robustness intervention; approved benign and compromised-source behavior may remain observationally indistinguishable"}
