"""Source-effect guards through genuine signed native fixture admission."""
import copy
from pathlib import Path
import sys
import unittest

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/"deployment/corporate-services-v4"),str(Path(__file__).parent)]
import source_effects_v4 as effects
import causal_windows_v3 as causal
import test_native_v3_proof as signed


class SourceEffectsV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):signed.NativeV3ProofTests.setUpClass()
    @classmethod
    def tearDownClass(cls):signed.NativeV3ProofTests.tearDownClass()

    def setUp(self):
        self.f=signed.NativeV3ProofTests("runTest");self.f.setUp();self.addCleanup(self.f.doCleanups)
        batch=self.f.batch();cfg=self.f.profile["native_delegated_admission_v3"]
        admitted=signed.evidence.NativeV3AsOfAdmission(self.f.enrollment()).ingest(batch,admitted_at_epoch=signed.T+3.1)
        scheduler=causal.CausalAdmissionWindowsV3(run_id=cfg["run_id"],run_origin_epoch=cfg["run_origin_epoch"],
            reference_clock_id=cfg["reference_clock_id"],window_seconds=2.)
        for event in admitted:scheduler.ingest(event,pipeline_observed_epoch=signed.T+3.2)
        self.windows=list(scheduler.advance(reference_epoch=signed.T+4.))
        self.child=next(w for w in self.windows if w.as_record()["target_scope_id"]=="INTERNAL")

    def test_child_open_and_collection_alone_do_not_claim_observed_lateral_chain(self):
        history=effects.SourceEffectHistoryV4();history.observe_decision_batch([self.child])
        assessed=history.assess(self.child)
        self.assertTrue(assessed["supported_states"][0])
        self.assertTrue(assessed["supported_states"][3])
        self.assertFalse(assessed["supported_states"][4])
        self.assertFalse(assessed["supported_states"][5])
        self.assertFalse(assessed["benign_or_malicious_intent_proved"])

    def test_joint_proofs_in_either_window_order_support_same_child_local_collection(self):
        for windows in(self.windows,list(reversed(self.windows))):
            history=effects.SourceEffectHistoryV4();history.observe_decision_batch(windows)
            assessed=history.assess(self.child)
            self.assertTrue(assessed["supported_states"][4])
            self.assertTrue(assessed["supported_states"][5])
            values=assessed["numeric_features"]
            self.assertEqual(values["native_observed_child_open_count"],1.)
            self.assertEqual(values["native_observed_linked_child_chain_count"],1.)
            self.assertGreaterEqual(values["native_observed_inventory_after_child_open_count"],1.)
            self.assertGreaterEqual(values["native_observed_collection_after_child_open_count"],1.)
            proposal=effects.features.CausalFeatureProjectorV4(native_effect_history=history).project(self.child).authorized_record()
            self.assertEqual(proposal["numeric_features"]["native_observed_linked_child_chain_count"],1.)
            self.assertEqual(assessed["physical_agent_attribution"],"unresolved")
            self.assertFalse(assessed["GT_or_private_role_used"])
            self.assertFalse(assessed["absence_as_q0"])
            self.assertTrue(all(not v.get("remote_delivery_or_exfiltration_proved",False)for v in assessed["observed_effects"]))

    def test_raw_json_and_wrong_window_candidate_cannot_supply_effect_support(self):
        history=effects.SourceEffectHistoryV4()
        with self.assertRaisesRegex(effects.EffectError,"genuine_causal_window_batch"):
            history.observe_decision_batch([self.child.as_record()])
        history.observe_decision_batch(self.windows);w=self.child.as_record()
        score={"session_key":effects.session_identity(w),"candidate_state":5,
            "source_window_id":w["window_id"],"source_window_canonical_sha256":effects.features.sha(w),
            "identity":{k:w[k]for k in("run_id","reference_clock_id","run_origin_epoch","source_family",
                "session_source_epoch","public_entity_id","server_session_id","target_scope_id")}}
        self.assertEqual(history.candidate_mask([self.child],[score]),[True])
        changed=copy.deepcopy(score);changed["source_window_canonical_sha256"]="0"*64
        with self.assertRaisesRegex(effects.EffectError,"candidate_entity_mismatch"):
            history.candidate_mask([self.child],[changed])


if __name__=="__main__":unittest.main()
