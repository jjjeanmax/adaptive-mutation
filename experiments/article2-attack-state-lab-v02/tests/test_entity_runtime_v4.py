"""Genuine signed API replay composition and immutable prediction export."""
import hashlib
from pathlib import Path
import sys
import tempfile
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/"deployment/corporate-services-v4"),str(Path(__file__).parent)]
import entity_runtime_v4 as runtime
import train_normal_reference_v4 as reference
import test_development_replay_v3 as replay_fixture
import test_api_capture_admission_v3 as signed


class EntityRuntimeV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):signed.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):signed.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.source=signed.APICaptureAdmissionV3Tests("runTest");self.source.setUp();self.addCleanup(self.source.doCleanups)

    def prepared(self):
        first=self.source.fixture.request("/api/session")
        self.source.fixture.request("/api/login",method="POST",cookie=first["cookie"],body={"username":"qa_a","password":"wrong"})
        self.source.fixture.login(cookie=first["cookie"])
        enrolled=self.source.enrollment();args=self.source.arguments();files=self.source.series(enrolled,[args])
        batch=self.source.series_batch(files,args,enrolled)
        admitted=runtime.api.APIAsOfAdmissionV3(enrolled).ingest(batch,admitted_at_epoch=106.)
        builder=replay_fixture.ReservationFixture(self.source)
        builder.checkpoint("first",files,[(args[1],args[3])])
        unique={}
        for a in admitted:
            value=a.authorized_record();unique[(value["public_entity_id"],value["server_session_id"],value["target_scope_id"])]=value
        builder.roster(list(unique.values()));builder.schedule(replay_fixture.callback())
        return builder.run(),batch,self.source.files()["requests-v3.jsonl"]

    def test_original_failed_login_survives_verified_rotation_without_future_or_truth(self):
        parent,batch,journal=self.prepared()
        projected=runtime.project(parent,API_full_source_pairs=[(batch,journal)])
        record=projected.record()
        self.assertEqual(record["registered_tick_accounting"]["registered_ticks"],6)
        self.assertTrue(record["empty_or_pending_ticks_never_become_q0"])
        self.assertFalse(record["private_oracle_loaded"])
        self.assertFalse(record["live_decision_latency_measured"])
        values=[o.record()["numeric_features"]for o in projected.observations()]
        self.assertTrue(any(v["api_parent_auth_failure_count"]==1 for v in values))
        self.assertTrue(all(not v["supported_states"][3]and not v["supported_states"][4]and not v["supported_states"][5]
            for v in projected.effects()))
        self.assertTrue(all(type(o)is reference.ReferenceObservationV4 for o in projected.observations()))
        observed=[v for assessment in projected.effects()for v in assessment["observable_activity"]]
        self.assertTrue(any(v["observation"]=="failed_LDAP_attempts_verified_parent_SID"and v["value"]==1 for v in observed))
        self.assertTrue(all(v["malicious_intent_asserted"]is False for v in observed))

    def test_report_JSON_or_missing_original_API_history_cannot_be_promoted(self):
        parent,batch,journal=self.prepared()
        with self.assertRaisesRegex(reference.ReferenceError,"genuine_source_replay_required"):
            runtime.project(parent.authorized_record(),API_full_source_pairs=[(batch,journal)])
        with self.assertRaisesRegex(reference.ReferenceError,"full_original_API_source"):
            runtime.project(parent)
        with self.assertRaisesRegex(reference.ReferenceError,"genuine_API_batch"):
            runtime.project(parent,API_full_source_pairs=[(batch.authorized_record(),journal)])

    def test_prediction_bytes_are_flushed_once_and_cannot_overwrite_sealed_TEST(self):
        with tempfile.TemporaryDirectory()as root:
            target=Path(root)/"predictions.json"
            first={"variants":["raw","static_prior","elapsed_memory"],"TEST_labels_opened":False}
            result=runtime.persist_predictions_once(target,first)
            before=target.read_bytes()
            self.assertEqual(result["raw_sha256"],hashlib.sha256(before).hexdigest())
            with self.assertRaises(FileExistsError):runtime.persist_predictions_once(target,{"changed":True})
            self.assertEqual(target.read_bytes(),before)


if __name__=="__main__":unittest.main()
