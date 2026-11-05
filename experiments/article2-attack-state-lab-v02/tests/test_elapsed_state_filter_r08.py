"""Numerical direct-Q fixtures and conservative endpoint-fit refusals."""
import copy
import hashlib
import json
from pathlib import Path
import unittest

import numpy as np
from elapsed_state_filter import (ElapsedStateFilter, describe_observed_transition,
    elapsed_transition_matrix, fit_elapsed_transition)

RAW=(Path(__file__).resolve().parents[1]/"config/enterprise_research_r08.json").read_bytes()
PROTOCOL=json.loads(RAW)


def fixture_protocol():
    policy=copy.deepcopy(PROTOCOL);policy["temporal_policy"].update(min_observed_intervals_per_state=2,min_trajectories_per_state=2)
    raw=(json.dumps(policy,indent=2)+"\n").encode();return raw,hashlib.sha256(raw).hexdigest()


def episodes():
    return [{"trajectory_id":f"artificial-q{q}-{i}","samples":[{"receipt_time_s":float(t),"state_label":q if t<3 else(q+1)%6,"coverage":"observed"}for t in range(4)]}
            for q in range(6)for i in range(2)]


def generator():
    value=np.zeros((6,6));value[0,1]=.1;value[1,0]=.2;value[0,0]=-.1;value[1,1]=-.2;return value


class ElapsedStateFilterR08Tests(unittest.TestCase):
    def test_elapsed_exponential_identity_stochastic_semigroup_and_duration(self):
        Q=generator();np.testing.assert_allclose(elapsed_transition_matrix(Q,0),np.eye(6))
        short=elapsed_transition_matrix(Q,1);long=elapsed_transition_matrix(Q,10)
        self.assertFalse(np.allclose(short,long));self.assertTrue(np.all(long>=0));np.testing.assert_allclose(long.sum(axis=1),np.ones(6))
        np.testing.assert_allclose(elapsed_transition_matrix(Q,3)@elapsed_transition_matrix(Q,7),long,atol=1e-12)

    def test_first_actual_observation_uses_one_initial_prior_even_after_idle(self):
        pi=np.array([.6,.2,.05,.05,.05,.05]);model=[.1,.1,.1,.5,.1,.1]
        direct=ElapsedStateFilter(generator(),pi,PROTOCOL).update("E",model,receipt_time_s=50,coverage="observed")
        delayed=ElapsedStateFilter(generator(),pi,PROTOCOL)
        delayed.update("E",None,receipt_time_s=0,coverage="healthy_idle");delayed.update("E",None,receipt_time_s=40,coverage="healthy_idle")
        result=delayed.update("E",model,receipt_time_s=50,coverage="observed")
        np.testing.assert_allclose(result["prior_distribution"],pi);np.testing.assert_allclose(result["distribution"],direct["distribution"])
        self.assertTrue(result["first_observation_prior_used"]);self.assertIsNone(result["accepted_state"])

    def test_unobserved_cumulative_reset_vs_continuous_healthy_idle(self):
        pi=np.ones(6)/6;model=[.9,.02,.02,.02,.02,.02];missing=ElapsedStateFilter(generator(),pi,PROTOCOL)
        missing.update("E",model,receipt_time_s=0,coverage="observed")
        for time in(10,20):self.assertFalse(missing.update("E",None,receipt_time_s=time,coverage="unobserved")["unobserved_reset"])
        reset=missing.update("E",None,receipt_time_s=30,coverage="unobserved")
        self.assertTrue(reset["unobserved_reset"]);self.assertIsNone(reset["distribution"]);np.testing.assert_allclose(reset["prior_distribution"],pi)
        fresh=missing.update("E",model,receipt_time_s=31,coverage="observed");self.assertTrue(fresh["first_observation_prior_used"])
        healthy=ElapsedStateFilter(generator(),pi,PROTOCOL);healthy.update("E",model,receipt_time_s=0,coverage="observed")
        idle=healthy.update("E",None,receipt_time_s=60,coverage="healthy_idle");self.assertFalse(idle["unobserved_reset"])
        self.assertFalse(idle["observed_transition"]);self.assertIsNone(idle["distribution"]);self.assertFalse(np.allclose(idle["prior_distribution"],pi))

    def test_endpoint_support_does_not_identify_dwell_or_transition_path(self):
        raw,pin=fixture_protocol();artifact=fit_elapsed_transition(episodes(),raw,protocol_sha256=pin)
        self.assertEqual(artifact["status"],"refused_state_path_not_independently_confirmed");self.assertIsNone(artifact["Q"])
        self.assertEqual(artifact["support"]["exposure_s_per_state"],[0.]*6)
        self.assertEqual(artifact["support"]["off_diagonal_transition_counts"],[[0]*6 for _ in range(6)])
        diagnostics=artifact["diagnostics"];self.assertFalse(diagnostics["endpoint_delta_is_confirmed_dwell"])
        self.assertFalse(diagnostics["equal_endpoints_prove_no_hidden_transition"])
        screening=diagnostics["endpoint_screening_not_confirmed_dwell"]
        self.assertEqual(screening["sum_receipt_delta_s_by_left_endpoint_state"],[6.]*6)
        self.assertEqual(screening["formal_sample_support_met"],[True]*6)
        replay=json.loads(json.dumps(artifact,sort_keys=True));self.assertEqual(replay,artifact)
        with self.assertRaisesRegex(ValueError,"not fitted"):ElapsedStateFilter.from_artifact(replay,protocol_sha256=pin)

    def test_full_twenty_interval_ten_trajectory_screen_still_refuses_state_path(self):
        data=[{"trajectory_id":f"artificial-q{q}-{i}","samples":[
            {"receipt_time_s":float(t),"state_label":q,"coverage":"observed"}for t in range(21)]}
            for q in range(6)for i in range(10)]
        artifact=fit_elapsed_transition(data,RAW,protocol_sha256=hashlib.sha256(RAW).hexdigest())
        self.assertEqual(artifact["status"],"refused_state_path_not_independently_confirmed");self.assertIsNone(artifact["Q"])
        self.assertEqual(artifact["support"]["exposure_s_per_state"],[0.]*6)
        diagnostic=artifact["diagnostics"]["endpoint_screening_not_confirmed_dwell"]
        self.assertEqual(diagnostic["formal_sample_support_met"],[True]*6)
        self.assertEqual(diagnostic["trajectories_per_left_endpoint_state"],[10]*6)

    def test_rechecksummed_legacy_endpoint_fit_or_self_asserted_path_is_not_admitted(self):
        raw,pin=fixture_protocol();artifact=fit_elapsed_transition(episodes(),raw,protocol_sha256=pin)
        artifact["status"]="fitted_train_candidate";artifact["Q"]=generator().tolist()
        artifact["diagnostics"]["independent_train_state_path_admitted"]=True
        body={k:v for k,v in artifact.items()if k!="artifact_sha256"}
        artifact["artifact_sha256"]=hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()
        with self.assertRaisesRegex(ValueError,"state-path artifact admission is not implemented"):
            ElapsedStateFilter.from_artifact(artifact,protocol_sha256=pin)

    def test_frozen_full_support_requirements_refuse_small_or_non_train_data(self):
        artifact=fit_elapsed_transition(episodes(),RAW,protocol_sha256=hashlib.sha256(RAW).hexdigest())
        self.assertEqual(artifact["status"],"refused_insufficient_train_support");self.assertIsNone(artifact["Q"])
        with self.assertRaisesRegex(ValueError,"not fitted"):ElapsedStateFilter.from_artifact(artifact)
        raw,pin=fixture_protocol()
        with self.assertRaisesRegex(ValueError,"TRAIN only"):fit_elapsed_transition(episodes(),raw,partition="test",protocol_sha256=pin)
        with self.assertRaisesRegex(ValueError,"pin mismatch"):fit_elapsed_transition(episodes(),raw,protocol_sha256="0"*64)
        mixed=episodes();mixed[0]["partition"]="validation"
        with self.assertRaisesRegex(ValueError,"TRAIN episode"):fit_elapsed_transition(mixed,raw,protocol_sha256=pin)

    def test_missing_unknown_and_healthy_idle_do_not_attest_continuous_state(self):
        raw,pin=fixture_protocol();samples=[(0,0,"observed"),(10,0,"unobserved"),(20,1,"observed"),
            (30,None,"observed"),(40,2,"observed"),(100,2,"healthy_idle")]
        data=[{"trajectory_id":"artificial-missing","samples":[{"receipt_time_s":t,"state_label":q,"coverage":c}for t,q,c in samples]}]
        artifact=fit_elapsed_transition(data,raw,protocol_sha256=pin);support=artifact["support"]
        self.assertEqual(support["exposure_s_per_state"],[0.]*6);self.assertEqual(support["skipped_intervals"],{"unknown_endpoint":2,"unobserved_interval":1})
        diagnostic=artifact["diagnostics"]["endpoint_screening_not_confirmed_dwell"]
        self.assertEqual(diagnostic["sum_receipt_delta_s_by_left_endpoint_state"],[10.,0.,60.,0.,0.,0.])
        self.assertEqual(sum(support["off_diagonal_transition_counts"][2]),0)

    def test_out_of_order_clock_invalid_distribution_capacity_and_explicit_reset(self):
        policy=copy.deepcopy(PROTOCOL);policy["history_policy"]["max_entities"]=1
        model=ElapsedStateFilter(generator(),np.ones(6)/6,policy);model.update("E",np.ones(6)/6,receipt_time_s=10,coverage="observed")
        with self.assertRaises(ValueError):model.update("E",np.ones(6)/6,receipt_time_s=9,coverage="observed")
        with self.assertRaises(ValueError):model.update("E",[float("nan")]*6,receipt_time_s=11,coverage="observed")
        cap=model.update("other",np.ones(6)/6,receipt_time_s=11,coverage="observed");self.assertEqual(cap["status"],"refused_capacity");self.assertIsNone(cap["distribution"])
        model.reset("E",reason="clock_domain_changed");self.assertTrue(model.update("E",np.ones(6)/6,receipt_time_s=1,coverage="observed")["first_observation_prior_used"])

    def test_missing_model_keeps_observed_coverage_distinct_from_missing_sensor(self):
        pi=np.ones(6)/6;filter=ElapsedStateFilter(generator(),pi,PROTOCOL)
        first=filter.update("cold_role",None,receipt_time_s=0,coverage="observed")
        absent=filter.update("cold_role",None,receipt_time_s=40,coverage="observed")
        self.assertEqual(first["status"],"no_model_emission");self.assertEqual(absent["coverage"],"observed")
        self.assertIsNone(absent["distribution"]);self.assertIsNone(absent["accepted_state"])
        self.assertFalse(absent["model_observation_available"]);self.assertFalse(absent["unobserved_reset"])
        self.assertFalse(absent["native_evidence_proved"])
        actual=filter.update("cold_role",[.8,.04,.04,.04,.04,.04],receipt_time_s=41,coverage="observed")
        self.assertTrue(actual["first_observation_prior_used"]);np.testing.assert_allclose(actual["prior_distribution"],pi)
        missing_model=filter.update("cold_role",None,receipt_time_s=71,coverage="observed")
        expected=np.asarray(actual["distribution"])@elapsed_transition_matrix(generator(),30)
        np.testing.assert_allclose(missing_model["prior_distribution"],expected);self.assertIsNone(missing_model["distribution"])
        missing_sensor=filter.update("cold_role",None,receipt_time_s=101,coverage="unobserved")
        self.assertTrue(missing_sensor["unobserved_reset"]);self.assertEqual(missing_sensor["coverage"],"unobserved")

    def test_protocol_text_pin_accepts_git_crlf_but_not_changed_policy(self):
        pin=hashlib.sha256(RAW).hexdigest();crlf=RAW.replace(b"\n",b"\r\n")
        lf=fit_elapsed_transition(episodes(),RAW,protocol_sha256=pin)
        windows=fit_elapsed_transition(episodes(),crlf,protocol_sha256=pin)
        self.assertEqual(lf,windows)
        with self.assertRaisesRegex(ValueError,"pin mismatch"):
            fit_elapsed_transition(episodes(),crlf.replace(b'"max_entities": 4096',b'"max_entities": 4095'),protocol_sha256=pin)

    def test_forecast_is_never_an_observed_transition_or_current_native_proof(self):
        left={"entity_key":"E","receipt_time_s":0,"accepted_state":0,"evidence_admitted":True}
        right={"entity_key":"E","receipt_time_s":10,"accepted_state":4,"evidence_admitted":True}
        self.assertEqual(describe_observed_transition(left,right,coverage="unobserved")["status"],"unobserved_interval")
        self.assertEqual(describe_observed_transition(left,right,coverage="healthy_idle")["status"],"healthy_idle_no_observed_state_transition")
        final=describe_observed_transition(left,right,coverage="observed");self.assertEqual(final["status"],"changed");self.assertFalse(final["native_evidence_proved"])
        right["accepted_state"]=None;self.assertEqual(describe_observed_transition(left,right,coverage="observed")["status"],"unavailable")

    def test_import_and_use_do_not_change_legacy_fixed_discrete_filter(self):
        from r07_models import causal_filter
        rows=[({"family_id":"legacy","window_index":n},{})for n in(0,100)]
        A=np.eye(6);A[0,:2]=[.5,.5];p=np.ones((2,6))/6;pi=np.array([1.,0,0,0,0,0])
        before=causal_filter(rows,p,A,pi).tobytes()
        modern=ElapsedStateFilter(generator(),np.ones(6)/6,PROTOCOL);modern.update("E",np.ones(6)/6,receipt_time_s=1,coverage="observed")
        self.assertEqual(causal_filter(rows,p,A,pi).tobytes(),before)
        np.testing.assert_array_equal(causal_filter(rows,p,A,pi)[1,:2],[.5,.5])


if __name__=="__main__":unittest.main()
