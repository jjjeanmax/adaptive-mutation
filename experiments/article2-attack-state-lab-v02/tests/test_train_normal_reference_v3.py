"""TRAIN reference mathematics and leakage guards over software boundaries.

Structural fixtures replace source admission exactly as existing feature tests;
they are not real kernel/benign-role evidence. No actual dataset is fitted.
"""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB),str(Path(__file__).resolve().parent),str(LAB/"deployment/corporate-services-v3")]
import causal_features_v3 as features
import causal_windows_v3 as windows
from test_causal_features_v3 import structural_window
import train_normal_reference_v3 as reference

CTX={"service_class":"public_api","authentication_class":"authenticated_session","business_role":"employee"}
NAMES=("event_count","observed_density_per_s","route_entropy_bits","api_auth_success_fraction",
       "train_new_route_fraction","train_new_object_fraction")


def altered_source_window(window, *, width=2., authentication=None):
    """Same explicit software source-boundary substitute as structural_window."""
    row=window.as_record();scheduler=windows.CausalAdmissionWindowsV3(run_id=row["run_id"],
        reference_clock_id=row["reference_clock_id"],run_origin_epoch=row["run_origin_epoch"],window_seconds=width)
    for item in row["activity"]:
        admission=copy.deepcopy(item["admission"])
        if authentication is not None:admission["payload"]["api_fact"]["authentication"]=authentication
        with patch.object(windows,"_protected_record",lambda v:copy.deepcopy(v)):
            scheduler.ingest(admission,pipeline_observed_epoch=item["pipeline_observed_epoch"])
    return scheduler.advance(reference_epoch=row["emitted_at_epoch"])[0]


def observation(index, *, sessions=10, events=1, route="/api/items/1", sid=None, run="run", family="api",
                clock="clock",width=2.,step=.001,event_prefix=None):
    block=index//max(1,sessions);at=100.+2*block
    window=structural_window(family=family,observed=at+.5,start=at+.1,step=step,events=events,
        sid=sid or "SID-"+str(index%sessions),run_id=run,clock=clock,event_prefix=event_prefix or "request-"+str(index)+"-",
        routes=[route]*events if family=="api"else None)
    if width!=2.:window=altered_source_window(window,width=width)
    proposal=features.CausalFeatureProjectorV3(window_seconds=width).project(window)
    return reference.observation_from_pair(proposal,window),proposal,window


def inventory(count=30, *, sessions=10, components=3, events=1, label=0, context=CTX):
    observations=[];annotations=[]
    for i in range(count):
        row,_,_=observation(i,sessions=sessions,events=events(i)if callable(events)else events)
        observations.append(row);annotations.append({"feature_id":row.record()["feature_id"],"partition":"train",
            "state_label":label,"component_id":"component-"+str((i%sessions)%components),"public_context":dict(context)})
    return observations,annotations


def fit(rows,annotations, *, names=NAMES, partition="train", digest=None, provenance=None):
    digest=digest or reference.training_digest(rows,annotations)
    provenance=provenance or {"kind":"external_TRAIN_label_component_provenance_v3","train_inventory_sha256":digest,
        "label_evidence_inventory_sha256":"a"*64,"component_inventory_sha256":"b"*64,"public_context_enrollment_sha256":"c"*64}
    return reference.fit_train_reference(rows,annotations,partition=partition,expected_train_digest=digest,
        provenance=provenance,feature_names=names,software_fixture=True,
        expected_reference_clock_id="clock",expected_window_seconds=2.)


def transform(model,row,ctx=CTX):
    return reference.transform_reference(model,row,public_context=ctx,allow_software_fixture=True)


class TrainReferenceV3Tests(unittest.TestCase):
    def test_exact_sealed_pair_and_immutable_copies(self):
        row,proposal,window=observation(0)
        with self.assertRaisesRegex(reference.ReferenceError,"exact_sealed"):
            reference.observation_from_pair(proposal.authorized_record(),window)
        other,_,other_window=observation(1)
        with self.assertRaisesRegex(reference.ReferenceError,"pair_mismatch"):
            reference.observation_from_pair(proposal,other_window)
        detached=row.record();detached["numeric_features"]["event_count"]=999
        self.assertEqual(row.record()["numeric_features"]["event_count"],1.)
        with self.assertRaises(AttributeError):row.anything=True

    def test_only_TRAIN_partition_and_reserved_join_digest(self):
        rows,labels=inventory();digest=reference.training_digest(rows,labels)
        for part in("calibration","policy","test","TRAIN"):
            with self.subTest(part=part),self.assertRaisesRegex(reference.ReferenceError,"requires_TRAIN"):
                fit(rows,labels,partition=part)
        bad=copy.deepcopy(labels);bad[-1]["partition"]="test"
        with self.assertRaisesRegex(reference.ReferenceError,"non_TRAIN"):fit(rows,bad)
        with self.assertRaisesRegex(reference.ReferenceError,"digest_mismatch"):fit(rows,labels,digest="d"*64)
        bad=copy.deepcopy(labels);bad[-1]["state_label"]=1
        with self.assertRaisesRegex(reference.ReferenceError,"digest_mismatch"):fit(rows,bad,digest=digest)

    def test_independent_provenance_is_required_but_not_attested(self):
        rows,labels=inventory()
        with self.assertRaisesRegex(reference.ReferenceError,"external_label_component"):
            fit(rows,labels,provenance={"permit":True,"q0":True})
        model=fit(rows,labels);data=model.record()
        self.assertEqual(data["authority"],"none")
        self.assertFalse(data["notes"]["source_labels_components_and_public_context_attested"])
        self.assertFalse(data["notes"]["classifier_fitted"])

    def test_global_30_windows_10_sessions_3_components_is_not_lowered(self):
        for count,sessions,components in((29,10,3),(30,9,3),(30,10,2)):
            with self.subTest(count=count,sessions=sessions,components=components):
                rows,labels=inventory(count,sessions=sessions,components=components)
                with self.assertRaisesRegex(reference.ReferenceError,"30_windows_10_SID_epochs_3_components"):
                    fit(rows,labels)
        rows,labels=inventory();self.assertEqual(fit(rows,labels).record()["normal_support"],{"windows":30,"sessions":10,"components":3})

    def test_unknown_and_nonzero_labels_never_become_q0(self):
        for label in(None,1):
            rows,annotations=inventory(label=label)
            with self.assertRaisesRegex(reference.ReferenceError,"normal_TRAIN_requires"):fit(rows,annotations)

    def test_replayed_features_events_and_window_positions_cannot_inflate_support(self):
        rows,labels=inventory()
        with self.assertRaisesRegex(reference.ReferenceError,"duplicate_or_mismatched"):
            fit(rows+[rows[0]],labels+[labels[0]])
        # A different source observation does not create another copy of the
        # same source-SID/clock/decision window either.
        duplicate,_,_=observation(100,sid="SID-0",sessions=1000)
        annotation={**labels[0],"feature_id":duplicate.record()["feature_id"]}
        with self.assertRaisesRegex(reference.ReferenceError,"decision_window_repeated"):
            fit(rows+[duplicate],labels+[annotation])
        replay,_,_=observation(100,sid="SID-0",event_prefix="request-0-")
        annotation={**labels[0],"feature_id":replay.record()["feature_id"]}
        with self.assertRaisesRegex(reference.ReferenceError,"source_observation_replayed"):
            fit(rows+[replay],labels+[annotation])

    def test_run_aliases_do_not_create_new_SID_epochs_or_components(self):
        rows=[];labels=[]
        for i in range(30):
            row,_,_=observation(i,sessions=1,sid="same-real-SID",run="renamed-run-"+str(i));rows.append(row)
            labels.append({"feature_id":row.record()["feature_id"],"partition":"train","state_label":0,
                "component_id":"one-component","public_context":dict(CTX)})
        with self.assertRaisesRegex(reference.ReferenceError,"normal_TRAIN_requires"):fit(rows,labels)
        labels[-1]["component_id"]="renamed-component"
        with self.assertRaisesRegex(reference.ReferenceError,"cannot_be_renamed"):fit(rows,labels)

    def test_constant_count_and_density_use_physical_floors(self):
        rows,labels=inventory();model=fit(rows,labels,names=("event_count","observed_density_per_s","http_latency_mean_ms"))
        profile=next(p for p in model.record()["profiles"]if p["tier"]==0)
        self.assertGreaterEqual(profile["stats"]["event_count"]["scale"],1.)
        self.assertGreaterEqual(profile["stats"]["observed_density_per_s"]["scale"],.5)
        self.assertIsNone(profile["stats"]["http_latency_mean_ms"])
        query,_,_=observation(100,events=2)
        result=transform(model,query)
        self.assertAlmostEqual(result["deviations"]["event_count"],1.)
        self.assertAlmostEqual(result["deviations"]["observed_density_per_s"],1.)
        self.assertEqual(result["observed_values"]["http_latency_mean_ms"],2.)
        self.assertEqual(result["availability"]["http_latency_mean_ms"],1.)
        self.assertIsNone(result["deviations"]["http_latency_mean_ms"])
        self.assertEqual(result["deviation_unavailable_reasons"]["http_latency_mean_ms"],"typed_latency_floor_not_prospectively_frozen")

    def test_missing_uses_TRAIN_median_mask_and_not_fake_zero_anomaly(self):
        rows,labels=inventory(events=lambda i:3 if i<5 else 1);model=fit(rows,labels)
        stats=next(p for p in model.record()["profiles"]if p["tier"]==0)["stats"]["route_entropy_bits"]
        self.assertEqual(stats["availability_support"]["windows"],5)
        self.assertTrue(stats["availability_support_is_not_an_extra_minimum"])
        query,_,_=observation(100,events=1);result=transform(model,query)
        self.assertEqual(result["TRAIN_median_filled_values"]["route_entropy_bits"],0.)
        self.assertEqual(result["availability"]["route_entropy_bits"],0.)
        self.assertIsNone(result["deviations"]["route_entropy_bits"])
        self.assertIsNone(result["TRAIN_median_filled_values"]["api_auth_success_fraction"])
        self.assertIn("api_auth_success_fraction",result["all_missing_TRAIN_columns"])

    def test_all_missing_reference_stays_unavailable_and_fixture_is_explicit(self):
        rows,labels=inventory();model=fit(rows,labels,names=("api_auth_success_fraction",));query,_,_=observation(100)
        with self.assertRaisesRegex(reference.ReferenceError,"fixture_reference"):
            reference.transform_reference(model,query,public_context=CTX)
        result=transform(model,query)
        self.assertIsNone(result["anomaly_score"]);self.assertFalse(result["anomaly_available"])
        self.assertEqual(result["availability"],{"api_auth_success_fraction":0.})

    def test_known_sets_use_q0_TRAIN_only_and_never_learn_from_transform(self):
        rows,labels=inventory()
        for i,q in((100,1),(101,None)):
            row,_,_=observation(i,sid="other-SID-"+str(i),route="/api/items/"+str(i));rows.append(row)
            labels.append({"feature_id":row.record()["feature_id"],"partition":"train","state_label":q,
                "component_id":"other-"+str(i),"public_context":dict(CTX)})
        model=fit(rows,labels);before=model.record()
        query,_,_=observation(200,route="/api/items/999");result=transform(model,query)
        self.assertEqual(result["observed_values"]["train_new_route_fraction"],1.)
        self.assertEqual(result["observed_values"]["train_new_object_fraction"],1.)
        self.assertEqual(transform(model,query),result)
        self.assertEqual(model.record(),before)
        for profile in before["profiles"]:
            self.assertNotIn(reference.sha("/api/items/100"),profile["known_routes"])
            self.assertNotIn(reference.sha("100"),profile["known_objects"])

    def test_context_fallback_is_explicit_and_operation_is_not_a_key(self):
        rows,labels=inventory();model=fit(rows,labels);query,_,_=observation(100,route="/unseen-operation")
        unseen={**CTX,"business_role":"new-public-role"};result=transform(model,query,unseen)
        self.assertEqual(result["context_selection_path"][0]["status"],"unseen_context")
        self.assertTrue(result["context_fallback_used"]);self.assertEqual(result["selected_profile"]["tier"],1)
        self.assertFalse(result["domain_applicability_established"])
        missing={**CTX,"authentication_class":None,"business_role":None};result=transform(model,query,missing)
        self.assertEqual(set(result["missing_public_context_dimensions"]),{"authentication_class","business_role"})

    def test_families_do_not_share_normal_reference(self):
        rows,labels=inventory();model=fit(rows,labels);native,_,_=observation(100,family="native")
        with self.assertRaisesRegex(reference.ReferenceError,"source_family_mismatch"):transform(model,native)
        extra={**labels[0],"feature_id":native.record()["feature_id"],"component_id":"native-component"}
        with self.assertRaisesRegex(reference.ReferenceError,"one_source_family"):fit(rows+[native],labels+[extra])

    def test_reference_export_cannot_mutate_frozen_statistics(self):
        rows,labels=inventory();model=fit(rows,labels);snapshot=model.record();detached=model.record()
        detached["imputation"]["event_count"]["median"]=999
        detached["profiles"][0]["known_routes"].append("f"*64)
        self.assertEqual(model.record(),snapshot)
        self.assertNotIn("state_label",json.dumps(transform(model,rows[0])))

    def test_one_enrolled_clock_and_one_window_exposure(self):
        rows,labels=inventory();model=fit(rows,labels)
        for kwargs,reason in(({"clock":"unbridged-clock"},"reference_clock"),({"width":1.},"window_exposure")):
            query,_,_=observation(100,**kwargs)
            with self.assertRaisesRegex(reference.ReferenceError,reason):transform(model,query)
            annotation={**labels[0],"feature_id":query.record()["feature_id"]}
            with self.assertRaisesRegex(reference.ReferenceError,reason):fit(rows+[query],labels+[annotation])

    def test_legitimate_history_does_not_repeat_original_activity(self):
        projector=features.CausalFeatureProjectorV3();inputs=[];annotations=[]
        for i in range(2):
            window=structural_window(sid="history-SID",observed=100.5+2*i,start=100.1+2*i,event_prefix="history-"+str(i)+"-")
            proposal=projector.project(window)
            if i:
                self.assertEqual(proposal.authorized_record()["numeric_features"]["long_prior_event_count"],1.)
                self.assertEqual(len(proposal.authorized_record()["timing"]["event_times"]),1)
            row=reference.observation_from_pair(proposal,window);inputs.append(row)
            annotations.append({"feature_id":row.record()["feature_id"],"partition":"train","state_label":0,"component_id":"one-component","public_context":dict(CTX)})
        self.assertEqual(len(reference.training_digest(inputs,annotations)),64)

    def test_imputation_may_use_other_TRAIN_labels_but_normal_statistics_do_not(self):
        rows,labels=inventory()
        for i,q,step in((100,1,.06),(101,None,.08)):
            row,_,_=observation(i,events=3,step=step,sid="non-normal-"+str(i));rows.append(row)
            labels.append({"feature_id":row.record()["feature_id"],"partition":"train","state_label":q,"component_id":"extra-"+str(i),"public_context":dict(CTX)})
        model=fit(rows,labels,names=("event_count","inter_event_gap_mean_s"));data=model.record()
        self.assertAlmostEqual(data["imputation"]["inter_event_gap_mean_s"]["median"],.07)
        self.assertIsNone(next(p for p in data["profiles"]if p["tier"]==0)["stats"]["inter_event_gap_mean_s"])
        self.assertEqual(next(p for p in data["profiles"]if p["tier"]==0)["stats"]["event_count"]["median"],1.)

    def test_later_observed_column_does_not_create_missing_TRAIN_reference(self):
        rows,labels=inventory();model=fit(rows,labels,names=("api_auth_success_fraction",))
        _,_,window=observation(100)
        window=altered_source_window(window,authentication={"method":"ldap_bind","result":"success"})
        query=reference.observation_from_pair(features.CausalFeatureProjectorV3().project(window),window)
        result=transform(model,query)
        self.assertEqual(result["availability"]["api_auth_success_fraction"],1.)
        self.assertEqual(result["observed_values"]["api_auth_success_fraction"],1.)
        self.assertIsNone(result["deviations"]["api_auth_success_fraction"])
        self.assertIsNone(result["anomaly_score"])
        self.assertIn("api_auth_success_fraction",result["all_missing_TRAIN_columns"])

    def test_pinned_JSON_roundtrip_without_fit_or_pickle(self):
        rows,labels=inventory();model=fit(rows,labels);raw=reference.serialize_reference(model)
        loaded=reference.load_reference_artifact(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest(),
            expected_canonical_sha256=reference.sha(model.record()),allow_software_fixture=True)
        self.assertIsNot(loaded,model);self.assertEqual(loaded.record(),model.record())
        self.assertEqual(transform(loaded,rows[0]),transform(model,rows[0]))
        self.assertEqual(reference.serialize_reference(loaded),raw)
        with self.assertRaisesRegex(reference.ReferenceError,"fixture_reference"):
            reference.load_reference_artifact(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest(),expected_canonical_sha256=reference.sha(model.record()))

    def test_loader_rejects_wrong_digest_and_contract_tampering(self):
        rows,labels=inventory();model=fit(rows,labels);raw=reference.serialize_reference(model);canonical_sha=reference.sha(model.record())
        with self.assertRaisesRegex(reference.ReferenceError,"RAW_artifact_pin"):
            reference.load_reference_artifact(raw,expected_raw_sha256="0"*64,expected_canonical_sha256=canonical_sha,allow_software_fixture=True)
        with self.assertRaisesRegex(reference.ReferenceError,"canonical_artifact_pin"):
            reference.load_reference_artifact(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest(),expected_canonical_sha256="0"*64,allow_software_fixture=True)
        mutations=[lambda d:d.update(reference_module_sha256="0"*64),lambda d:d.update(feature_module_sha256="0"*64),
            lambda d:d["floors"].update(event_count=1e-6),lambda d:d["imputation"]["api_auth_success_fraction"].update(median=0.),
            lambda d:d.update(profiles=[p for p in d["profiles"]if p["tier"]!=3])]
        for mutate in mutations:
            data=model.record();mutate(data);changed=reference.canonical(data)+b"\n"
            with self.subTest(mutation=mutate),self.assertRaises(reference.ReferenceError):
                reference.load_reference_artifact(changed,expected_raw_sha256=hashlib.sha256(changed).hexdigest(),expected_canonical_sha256=reference.sha(data),allow_software_fixture=True)

    def test_loader_rejects_duplicate_JSON_and_unapproved_latency_scale(self):
        duplicate=b'{"kind":"x","kind":"x"}'
        with self.assertRaisesRegex(reference.ReferenceError,"duplicate_reference_JSON"):
            reference.load_reference_artifact(duplicate,expected_raw_sha256=hashlib.sha256(duplicate).hexdigest(),expected_canonical_sha256=reference.sha({"kind":"x"}),allow_software_fixture=True)
        rows,labels=inventory();model=fit(rows,labels,names=("http_latency_mean_ms",));data=model.record()
        self.assertIsNone(data["floors"]["http_latency_mean_ms"])
        data["floors"]["http_latency_mean_ms"]=1000.;raw=reference.canonical(data)+b"\n"
        with self.assertRaises(reference.ReferenceError):
            reference.load_reference_artifact(raw,expected_raw_sha256=hashlib.sha256(raw).hexdigest(),expected_canonical_sha256=reference.sha(data),allow_software_fixture=True)


if __name__=="__main__":unittest.main()
