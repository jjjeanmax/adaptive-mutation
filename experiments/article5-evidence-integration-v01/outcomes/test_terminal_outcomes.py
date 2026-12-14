"""Semantic tests using declared synthetic contract fixtures, not attack trials."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from terminal_outcomes import (
    BINDING_KEYS, BUNDLE_SCHEMA, PLAN_SCHEMA, EvidenceError, EvidenceVerifier, decode, digest,
)


def moment(t, error=0):
    return {"earliest_ns": t-error, "latest_ns": t+error}


class ContractFixture:
    """All values here are deliberately synthetic; no measured experiment."""
    def __init__(self, root):
        self.root = Path(root)
        a = {k: "fixture_"+k for k in BINDING_KEYS}
        a.update(policy_id="fixture_full_method", horizon={"start_ns":1000, "end_ns":3000},
                 required_chain=["prediction","forecast","decision","execution"],
                 allowed_action_ids=["a0","aS"])
        self.assignment = a
        roles = {"est":"state_estimator", "fc":"forecast_provider", "ctl":"policy_controller",
                 "act":"actuator", "obs":"independent_target_observer"}
        sources = {sid:{"role":role, "source_epoch_id":"fixture_epoch_"+sid,
                        "measurement_domain":"fixture_domain_"+sid,
                        "organizational_domain":"same_fixture_operator",
                        "registration_evidence_ref":"synthetic-unit-fixture-only",
                        "label_depends_on_sources":[],
                        "required_channels":["protected_audit"] if sid=="obs" else []}
                   for sid,role in roles.items()}
        goal = {"semantic_class":"security_terminal", "observation_semantics":"goal_transition_event",
                "definition":"Synthetic boolean predicate for validator unit tests only.",
                "owner_review_ref":"no-real-owner-this-is-a-test-fixture",
                "predicate_version":"fixture_predicate_v1",
                "predicate":{"field_path":["goal_transition"],"equals":True},
                "observer_source_ids":["obs"], "positive_quorum":1}
        self.plan = {"schema":PLAN_SCHEMA,"study_id":a["study_id"],"registration_id":"fixture_registration",
                     "registered_ns":10,"clock_domain_id":"fixture_clock",
                     "evidence_origin":"test_fixture", "sources":sources,
                     "goals":{a["goal_id"]:goal}, "assignments":[a]}
        self.docs = {}
        self.bundle={"schema":BUNDLE_SCHEMA, "binding":{k:a[k] for k in BINDING_KEYS},
                     "chain":{},"witnesses":[],"coverage_closures":[]}
        self.put("prediction", "state_prediction","est",issued_time=moment(1100),available_time=moment(1150),phase_set=["q3"])
        self.put("forecast","forecast_snapshot","fc",issued_time=moment(100),available_time=moment(200),
                 forecast_id="fixture_U",forecast_version="v1",action_ids=["a0","aS"],
                 scope={k:a[k] for k in ("study_id","run_id","stage","context_id")} | {"allowed_target_ids":[a["target_id"]]})
        self.put("decision","policy_decision","ctl",time=moment(1300),policy_id=a["policy_id"],action_id="aS",
                 prediction_sha256=self.bundle["chain"]["prediction"]["sha256"],
                 forecast_sha256=self.bundle["chain"]["forecast"]["sha256"],forecast_id="fixture_U",forecast_version="v1")
        self.put("execution","execution_receipt","act",time=moment(1400),applied_time=moment(1450),status="applied",
                 action_id="aS",decision_sha256=self.bundle["chain"]["decision"]["sha256"])

    def put(self, name, kind, source_id, **kwargs):
        x={"artifact_id":"fixture_"+name,"kind":kind,"source_id":source_id,
           "source_epoch_id":self.plan["sources"][source_id]["source_epoch_id"],
           "clock_domain_id":"fixture_clock", "binding":deepcopy(self.bundle["binding"])}
        x.update(kwargs)
        self.docs[name]=x
        return self.save(name)

    def save(self,name):
        raw=(json.dumps(self.docs[name],sort_keys=True)+"\n").encode()
        p=self.root/(name+".json");p.write_bytes(raw)
        ref={"path":p.name,"sha256":digest(raw)}
        kind=self.docs[name]["kind"]
        if name in {"prediction","forecast","decision","execution"}:
            self.bundle["chain"][name]=ref
        else:
            key="witnesses" if kind=="terminal_observation" else "coverage_closures"
            old=[r for r in self.bundle[key] if r["path"]!=p.name]
            self.bundle[key]=old+[ref]
        return ref

    def positive(self,name="w1",source="obs",t=1800):
        return self.put(name,"terminal_observation",source,predicate_version="fixture_predicate_v1",
                        observation_semantics="goal_transition_event", channel_id="protected_audit",
                        time=moment(t),measurement={"goal_transition":True})

    def closure(self,goal_ids=None,name="closure",source="obs"):
        ids=[] if goal_ids is None else goal_ids
        return self.put(name,"coverage_closure",source,predicate_version="fixture_predicate_v1",
                        time=moment(3100),all_goal_events_included=True,
                        goal_event_ids=ids,goal_event_count=len(ids),
                        channels={"protected_audit":{"complete":True,"lost_records":0,"sequence_gaps":0,
                                  "intervals":[{"start_latest_ns":990,"end_earliest_ns":3010}]}})

    def verifier(self):
        raw=(json.dumps(self.plan,sort_keys=True)+"\n").encode()
        self.bundle["plan_sha256"]=digest(raw)
        return EvidenceVerifier(raw,self.root,digest(raw))

    def run(self):
        v=self.verifier()
        return v.audit([self.bundle])["rows"][0]


class TerminalOutcomeTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.f=ContractFixture(self.tmp.name)

    def outcome(self):
        return self.f.run()["terminal_outcome"]

    def test_positive_independent_event_and_linked_chain(self):
        self.f.positive();self.f.closure(["fixture_w1"])
        row=self.f.run()
        self.assertEqual(row["terminal_outcome"]["Y"],1)
        self.assertTrue(row["full_chain_and_terminal_evidence_verified"])
        self.assertFalse(row["terminal_outcome"]["organization_independence_verified_by_this_module"])
        self.assertFalse(row["terminal_outcome"]["independent_organization_declared"])

    def test_absence_without_observer_is_unknown(self):
        r=self.outcome()
        self.assertIsNone(r["Y"])
        self.assertIn("ABSENCE_WITHOUT_COMPLETE_OBSERVATION_IS_UNKNOWN",[x["code"] for x in r["issues"]])

    def test_complete_zero_event_closure_supports_bounded_zero(self):
        self.f.closure()
        r=self.outcome();self.assertEqual(r["Y"],0)
        self.assertEqual(r["status"],"goal_not_observed_in_complete_horizon")
        self.assertFalse(r["prevention_causally_established_by_one_episode"])

    def test_one_independent_positive_does_not_require_complete_negative_coverage(self):
        self.f.positive()
        self.assertEqual(self.outcome()["Y"],1)

    def test_partial_horizon_cannot_support_zero(self):
        self.f.closure()
        self.f.docs["closure"]["channels"]["protected_audit"]["intervals"][0]["end_earliest_ns"]=2999
        self.f.save("closure")
        self.assertIsNone(self.outcome()["Y"])

    def test_not_yet_closed_horizon_cannot_support_zero(self):
        self.f.closure();self.f.docs["closure"]["time"]=moment(2990);self.f.save("closure")
        self.assertIsNone(self.outcome()["Y"])

    def test_lost_channel_cannot_support_zero(self):
        self.f.closure();self.f.docs["closure"]["channels"]={};self.f.save("closure")
        self.assertIsNone(self.outcome()["Y"])

    def test_sequence_gap_cannot_support_zero(self):
        self.f.closure();self.f.docs["closure"]["channels"]["protected_audit"]["sequence_gaps"]=1;self.f.save("closure")
        self.assertIsNone(self.outcome()["Y"])

    def test_interval_gap_cannot_support_zero(self):
        self.f.closure();self.f.docs["closure"]["channels"]["protected_audit"]["intervals"]=[
            {"start_latest_ns":990,"end_earliest_ns":1500},{"start_latest_ns":1501,"end_earliest_ns":3010}]
        self.f.save("closure");self.assertIsNone(self.outcome()["Y"])

    def test_false_boolean_is_not_zero_loss_count(self):
        self.f.closure();self.f.docs["closure"]["channels"]["protected_audit"]["lost_records"]=False
        self.f.save("closure");self.assertIsNone(self.outcome()["Y"])

    def test_foreign_episode_witness_is_unknown(self):
        self.f.positive();self.f.docs["w1"]["binding"]["episode_id"]="other_episode";self.f.save("w1")
        self.assertIsNone(self.outcome()["Y"])

    def test_foreign_target_witness_is_unknown(self):
        self.f.positive();self.f.docs["w1"]["binding"]["target_id"]="other_target";self.f.save("w1")
        self.assertIsNone(self.outcome()["Y"])

    def test_source_epoch_change_is_unknown(self):
        self.f.positive();self.f.docs["w1"]["source_epoch_id"]="new_unregistered_boot";self.f.save("w1")
        self.assertIsNone(self.outcome()["Y"])

    def test_clock_domain_change_is_unknown(self):
        self.f.positive();self.f.docs["w1"]["clock_domain_id"]="other_clock";self.f.save("w1")
        self.assertIsNone(self.outcome()["Y"])

    def test_witness_time_uncertainty_crossing_horizon_is_unknown(self):
        self.f.positive(t=3000);self.f.docs["w1"]["time"]=moment(3000,10);self.f.save("w1")
        self.assertIsNone(self.outcome()["Y"])

    def test_policy_output_cannot_be_outcome_source(self):
        self.f.positive();self.f.docs["w1"]["source_id"]="ctl";self.f.docs["w1"]["source_epoch_id"]="fixture_epoch_ctl"
        self.f.save("w1");self.assertIsNone(self.outcome()["Y"])

    def test_label_derived_from_policy_is_unknown(self):
        self.f.positive();self.f.plan["sources"]["obs"]["label_depends_on_sources"]=["ctl"]
        self.assertIsNone(self.outcome()["Y"])

    def test_transitive_label_leakage_is_unknown(self):
        self.f.positive()
        self.f.plan["sources"]["intermediate"]=deepcopy(self.f.plan["sources"]["obs"])
        self.f.plan["sources"]["intermediate"]["label_depends_on_sources"]=["ctl"]
        self.f.plan["sources"]["obs"]["label_depends_on_sources"]=["intermediate"]
        self.assertIsNone(self.outcome()["Y"])

    def test_cycle_in_label_derivation_is_unknown(self):
        self.f.positive();self.f.plan["sources"]["obs"]["label_depends_on_sources"]=["obs"]
        self.assertIsNone(self.outcome()["Y"])

    def test_phase_or_snapshot_is_not_terminal_event(self):
        self.f.positive();self.f.docs["w1"]["observation_semantics"]="phase_interval";self.f.save("w1")
        self.assertIsNone(self.outcome()["Y"])

    def test_service_goal_is_not_relabelled_as_attack(self):
        self.f.positive();self.f.plan["goals"][self.f.assignment["goal_id"]]["semantic_class"]="service_postcondition"
        r=self.outcome();self.assertIsNone(r["Y"])
        self.assertEqual(r["status"],"outside_registered_security_endpoint")

    def test_hash_mismatch_does_not_create_known_outcome(self):
        self.f.positive();(self.f.root/'w1.json').write_text('{}')
        self.assertIsNone(self.outcome()["Y"])

    def test_conflicting_closure_is_unknown(self):
        self.f.positive();self.f.closure([])
        self.assertIsNone(self.outcome()["Y"])

    def test_lost_positive_event_reference_is_unknown(self):
        self.f.closure(["unavailable_terminal_event"])
        self.assertIsNone(self.outcome()["Y"])

    def test_more_names_in_one_measurement_domain_do_not_meet_quorum(self):
        s=deepcopy(self.f.plan["sources"]["obs"])
        self.f.plan["sources"]["obs2"]=s
        g=self.f.plan["goals"][self.f.assignment["goal_id"]]
        g["observer_source_ids"].append("obs2");g["positive_quorum"]=2
        with self.assertRaisesRegex(EvidenceError,"IMPOSSIBLE_POSITIVE_QUORUM"):
            self.f.verifier()

    def test_unknown_execution_does_not_remove_known_terminal_y(self):
        self.f.positive();self.f.docs["execution"]["status"]="unknown";self.f.save("execution")
        r=self.f.run();self.assertEqual(r["terminal_outcome"]["Y"],1)
        self.assertFalse(r["full_chain_and_terminal_evidence_verified"])
        self.assertTrue(r["retained_in_assigned_denominator"])

    def test_missing_control_log_does_not_remove_known_terminal_y(self):
        self.f.positive();del self.f.bundle["chain"]["decision"]
        r=self.f.run();self.assertEqual(r["terminal_outcome"]["Y"],1)
        self.assertEqual(r["chain"]["status"],"incomplete_or_invalid")

    def test_failed_execution_remains_analysable_assigned_trial(self):
        self.f.positive();self.f.docs["execution"]["status"]="failed";self.f.save("execution")
        r=self.f.run();self.assertEqual(r["terminal_outcome"]["Y"],1)
        self.assertTrue(r["retained_in_assigned_denominator"])
        self.assertEqual(r["chain"]["execution_status"],"failed")

    def test_input_unavailable_at_decision_invalidates_chain(self):
        self.f.positive();self.f.docs["prediction"]["available_time"]=moment(1350)
        ref=self.f.save("prediction");self.f.docs["decision"]["prediction_sha256"]=ref["sha256"]
        dref=self.f.save("decision");self.f.docs["execution"]["decision_sha256"]=dref["sha256"];self.f.save("execution")
        r=self.f.run();self.assertEqual(r["terminal_outcome"]["Y"],1)
        self.assertIn("INPUT_NOT_PROVABLY_AVAILABLE_BEFORE_DECISION",[i["code"] for i in r["chain"]["issues"]])

    def test_frozen_stage_forecast_can_precede_episode(self):
        self.f.closure();r=self.f.run()
        self.assertEqual(r["chain"]["status"],"verified")
        self.assertEqual(r["terminal_outcome"]["Y"],0)

    def test_forecast_different_target_scope_invalidates_chain(self):
        self.f.positive();self.f.docs["forecast"]["scope"]["allowed_target_ids"]=["another_target"]
        self.f.save("forecast")
        self.assertEqual(self.f.run()["chain"]["status"],"incomplete_or_invalid")

    def test_wrong_action_receipt_invalidates_chain_but_keeps_outcome(self):
        self.f.positive();self.f.docs["execution"]["action_id"]="a0";self.f.save("execution")
        r=self.f.run();self.assertEqual(r["terminal_outcome"]["Y"],1)
        self.assertFalse(r["full_chain_and_terminal_evidence_verified"])

    def test_missing_assigned_record_preserved_as_unknown(self):
        v=self.f.verifier();r=v.audit([])
        self.assertEqual(r["assigned_count"],1)
        self.assertEqual(r["terminal_counts"],{"unknown":1})
        self.assertEqual(r["by_assigned_policy"]["fixture_full_method"]["missingness_bounds"],[0,1])

    def test_duplicate_assignment_records_do_not_inflate_sample(self):
        self.f.positive();v=self.f.verifier();r=v.audit([self.f.bundle,deepcopy(self.f.bundle)])
        self.assertEqual(r["assigned_count"],1)
        self.assertIsNone(r["rows"][0]["terminal_outcome"]["Y"])
        self.assertEqual(r["rows"][0]["terminal_outcome"]["issues"][0]["code"],"DUPLICATE_ASSIGNMENT_RECORD")

    def test_unplanned_record_is_visible_without_changing_denominator(self):
        v=self.f.verifier();extra=deepcopy(self.f.bundle);extra["binding"]["assignment_id"]="not_assigned"
        r=v.audit([self.f.bundle,extra])
        self.assertEqual(r["assigned_count"],1);self.assertEqual(len(r["unplanned_records"]),1)

    def test_bundle_foreign_session_cannot_claim_terminal_y(self):
        self.f.positive();self.f.bundle["binding"]["session_id"]="another_session"
        self.assertIsNone(self.outcome()["Y"])

    def test_preregistered_plan_digest_required(self):
        raw=(json.dumps(self.f.plan)+"\n").encode()
        with self.assertRaisesRegex(EvidenceError,"PLAN_HASH_MISMATCH"):
            EvidenceVerifier(raw,self.f.root,'0'*64)

    def test_fixture_results_explicitly_not_empirical(self):
        v=self.f.verifier();r=v.audit([self.f.bundle])
        self.assertTrue(r["is_contract_test_fixture"])
        self.assertFalse(r["empirical_claim_certified_by_this_module"])

    def test_malformed_reference_map_is_reported_not_used_as_evidence(self):
        self.f.positive();self.f.bundle["chain"]=None
        self.assertEqual(self.f.run()["chain"]["status"],"incomplete_or_invalid")

    def test_malformed_bundle_binding_stays_unplanned(self):
        v=self.f.verifier();r=v.audit([{"binding":[]}])
        self.assertEqual(r["terminal_counts"],{"unknown":1})
        self.assertEqual(len(r["unplanned_records"]),1)

    def test_nonfinite_json_numbers_include_exponent_overflow(self):
        for value in ("1e309", "-1e309", "NaN", "Infinity", "-Infinity"):
            with self.subTest(value=value), self.assertRaisesRegex(EvidenceError,"NON_FINITE_JSON_NUMBER"):
                decode(('{"measurement":'+value+'}').encode())

    def test_wrong_predicate_value_type_is_unknown_not_negative(self):
        self.f.positive();self.f.docs["w1"]["measurement"]["goal_transition"]="true"
        self.f.save("w1");self.f.closure([])
        r=self.outcome();self.assertIsNone(r["Y"])
        self.assertIn("PREDICATE_TYPE_MISMATCH",[i["code"] for i in r["issues"]])

    def test_physical_episode_or_session_cannot_be_reassigned_to_other_policy(self):
        for reused_key, code in (("physical_episode_id","PHYSICAL_EPISODE_REUSED_ACROSS_ASSIGNMENTS"),
                                 ("episode_id","EPISODE_REUSED_ACROSS_ASSIGNMENTS"),
                                 ("session_id","SESSION_REUSED_ACROSS_ASSIGNMENTS")):
            extra=deepcopy(self.f.assignment)
            for key in ("assignment_id","physical_episode_id","episode_id","session_id"):
                if key != reused_key:
                    extra[key]+="_other"
            extra["policy_id"]="other_policy"
            self.f.plan["assignments"]=[self.f.assignment,extra]
            with self.subTest(reused_key=reused_key), self.assertRaisesRegex(EvidenceError,code):
                self.f.verifier()

    def test_upstream_measurement_domain_shared_with_control_is_unknown(self):
        self.f.positive()
        upstream=deepcopy(self.f.plan["sources"]["obs"])
        upstream["role"]="protected_service"
        upstream["measurement_domain"]=self.f.plan["sources"]["ctl"]["measurement_domain"]
        self.f.plan["sources"]["upstream"]=upstream
        self.f.plan["sources"]["obs"]["label_depends_on_sources"]=["upstream"]
        self.assertIsNone(self.outcome()["Y"])

    def test_common_upstream_does_not_create_two_independent_votes(self):
        upstream=deepcopy(self.f.plan["sources"]["obs"])
        upstream["measurement_domain"]="shared_upstream_domain"
        self.f.plan["sources"]["upstream"]=upstream
        self.f.plan["sources"]["obs"]["label_depends_on_sources"]=["upstream"]
        second=deepcopy(self.f.plan["sources"]["obs"])
        second["measurement_domain"]="second_wrapper_domain"
        self.f.plan["sources"]["obs2"]=second
        goal=self.f.plan["goals"][self.f.assignment["goal_id"]]
        goal["observer_source_ids"].append("obs2");goal["positive_quorum"]=2
        self.f.positive();self.f.positive("w2","obs2")
        r=self.outcome();self.assertIsNone(r["Y"])
        self.assertEqual(len(r["independent_positive_source_groups"]),1)

    def test_late_nonapplied_receipt_invalidates_chain_but_keeps_terminal_y(self):
        for status in ("held","rejected","failed"):
            self.f.positive();self.f.docs["execution"].update(status=status,time=moment(3100))
            self.f.save("execution");r=self.f.run()
            with self.subTest(status=status):
                self.assertEqual(r["terminal_outcome"]["Y"],1)
                self.assertIn("EXECUTION_OUTSIDE_REGISTERED_HORIZON",[x["code"] for x in r["chain"]["issues"]])


if __name__ == '__main__':
    unittest.main(verbosity=2)
