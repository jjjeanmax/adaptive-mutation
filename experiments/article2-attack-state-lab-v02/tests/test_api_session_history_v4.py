"""Signed software API fixtures; not empirical actor attribution or accuracy."""
import json
from pathlib import Path
import sys
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/"deployment/corporate-services-v4"),str(Path(__file__).resolve().parent)]
import api_session_history_v4 as history
import causal_features_v4 as features
import causal_windows_v3 as windows
import api_capture_admission_v3 as api
import test_api_capture_admission_v3 as source_fixture


class APISessionHistoryV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):source_fixture.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):source_fixture.APICaptureAdmissionV3Tests.tearDownClass()
    def setUp(self):
        self.source=source_fixture.APICaptureAdmissionV3Tests("runTest");self.source.setUp()
        self.addCleanup(self.source.doCleanups)

    def request(self,*args,**kwargs):return self.source.fixture.request(*args,**kwargs)

    def prepared(self,*,observed=107.):
        enrollment=self.source.enrollment();batch=self.source.batch(enrollment)
        admissions=api.APIAsOfAdmissionV3(enrollment).ingest(batch,admitted_at_epoch=106.)
        record=enrollment.authorized_record()["profile"]["api_capture_admission_v3"]
        scheduler=windows.CausalAdmissionWindowsV3(run_id=record["run_id"],
            reference_clock_id=record["reference_clock_id"],run_origin_epoch=record["run_origin_epoch"],window_seconds=2.)
        for item in admissions:scheduler.ingest(item,pipeline_observed_epoch=107.)
        result=history.ObservedAPIHistoryV4()
        result.ingest(batch,self.source.files()["requests-v3.jsonl"],admissions,pipeline_observed_epoch=observed)
        return result,scheduler.advance(reference_epoch=108.),batch,admissions

    def test_failed_parent_history_follows_verified_rotation_in_same_received_window(self):
        first=self.request()
        failed=self.request("/api/login",method="POST",cookie=first["cookie"],
            body={"username":"qa_a","password":"wrong"})
        self.source.fixture.login(cookie=failed["cookie"])
        result,ww,_,_=self.prepared()
        child=next(w for w in ww if any(item["admission"]["payload"]["api_fact"]["authentication"]
            and item["admission"]["payload"]["api_fact"]["authentication"]["result"]=="success" for item in w.as_record()["activity"]))
        context=result.context_for(child).record()
        self.assertEqual(context["numeric_features"]["api_parent_auth_failure_count"],1.)
        self.assertEqual(context["numeric_features"]["api_parent_observed_request_count"],2.)
        self.assertEqual(context["numeric_features"]["api_recent_observed_request_count"],3.)
        self.assertFalse(context["past_authentication_relabelled"])
        self.assertFalse(context["physical_agent_or_benign_intent_proved"])
        proposal=features.CausalFeatureProjectorV4(api_history=result).project(child).authorized_record()
        self.assertEqual(proposal["numeric_features"]["api_parent_auth_failure_count"],1.)
        self.assertNotIn("fixture-correct",json.dumps(context))

    def test_same_principal_does_not_join_unrelated_sessions(self):
        first=self.request()
        self.request("/api/login",method="POST",cookie=first["cookie"],
            body={"username":"qa_a","password":"wrong"})
        self.source.fixture.login(cookie=None)
        result,ww,_,_=self.prepared()
        child=next(w for w in ww if any(item["admission"]["payload"]["api_fact"]["authentication"]
            and item["admission"]["payload"]["api_fact"]["authentication"]["result"]=="success" for item in w.as_record()["activity"]))
        self.assertEqual(result.context_for(child).record()["numeric_features"]["api_parent_auth_failure_count"],0.)

    def test_late_observation_cannot_retroactively_enter_old_decision(self):
        self.request()
        result,ww,_,_=self.prepared(observed=109.)
        with self.assertRaisesRegex(history.HistoryError,"missing_current_window"):
            result.context_for(ww[0])

    def test_complete_protected_prefix_and_real_admissions_required(self):
        self.request();result,ww,batch,admissions=self.prepared()
        with self.assertRaisesRegex(history.HistoryError,"genuine_full"):
            history.ObservedAPIHistoryV4().ingest(batch.authorized_record(),b'',admissions,pipeline_observed_epoch=107.)
        raw=self.source.files()["requests-v3.jsonl"]
        changed=raw.replace(b'"sequence":1',b'"sequence":2',1)
        with self.assertRaisesRegex(history.HistoryError,"typed_prefix"):
            history.ObservedAPIHistoryV4().ingest(batch,changed,admissions,pipeline_observed_epoch=107.)
        with self.assertRaisesRegex(history.HistoryError,"replayed"):
            result.ingest(batch,raw,admissions,pipeline_observed_epoch=107.)


if __name__=="__main__":unittest.main()
