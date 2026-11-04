"""Aggregate schema/denominator fixtures; never measured metrics or synthetic plots."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

HERE=Path(__file__).resolve().parents[1]
specification=importlib.util.spec_from_file_location("cohort_result_summary_fixture",HERE/"summarize_results.py")
summary=importlib.util.module_from_spec(specification);specification.loader.exec_module(summary)


def metric(*, all_refused=False):
    predicted=[6]*6 if all_refused else[6,1,1,6,4,5]
    matrix=[[int(predicted[q]==column)for column in range(7)]for q in range(6)]
    accepted=0 if all_refused else 4;abstained=6-accepted
    return {"decision_policy":"accepted_and_attack_score_at_least_threshold","windows":6,"accepted":accepted,"abstained":abstained,
        "coverage":0. if all_refused else 2/3,"state":{"confusion_matrix":matrix,"true_labels":summary.STATES,"predicted_labels":summary.PREDICTED,
        "correct_fraction_all_windows":0. if all_refused else.5,"accepted_accuracy":None if all_refused else.75,
        "macro_f1_abstention_as_miss":0. if all_refused else.4,
        "per_state":[{"q":q,"support":1,"accepted":int(predicted[q]!=6),"abstained":int(predicted[q]==6),"precision":0.,"recall":0.,"f1":0.,"coverage":float(predicted[q]!=6)}for q in range(6)]},
        "binary":{"tn":1,"fp":0,"fn":5 if all_refused else 1,"tp":0 if all_refused else 4,"precision":None if all_refused else 1.,"recall":0. if all_refused else .8,"fpr":0.,"attack_support":5,"benign_support":1,"abstained_attack_windows":5 if all_refused else 1,"abstained_benign_windows":1,"threshold":.5}}


def fixture():
    training={"kind":"measured_corporate_state_only_candidate","test_bodies_opened":False,"test_evaluated":False,"models_sha256":"a"*64,"cohort_index_sha256":"b"*64,
        "feature_schema_id":"corporate-native-counts-v1","behavior_claims":summary.BEHAVIOR,
        "partitions":{name:{"observed_windows":6,"known_state_windows":6,"unknown_state_windows":0,"state_support":{q:1 for q in summary.STATES}}for name in("train","validation")},
        "decision_policy":{"max_validation_fpr":.05,"max_selective_risk":.10,"min_coverage":.70,"min_sources":1},
        "fit_inventory":{"secret-person-id":["private-principal-never-export"]}}
    report={"kind":"held_out_measured_state_only_candidate_evaluation","enterprise_evidence_gates_applied":True,"gate_timing":summary.TIMING,
        "metric_denominator":summary.DENOMINATOR,"training_manifest_sha256":"f"*64,"models_sha256":"a"*64,"cohort_index_sha256":"b"*64,
        "feature_schema_id":"corporate-native-counts-v1","behavior_claims":summary.BEHAVIOR,"known_truth_windows":6,"unknown_truth_windows":2,
        "predictions_saved_before_label_join_sha256":"c"*64,"full_gate_predictions_saved_before_label_join_sha256":"d"*64,
        "full_gate_episodes":[{"capture_id":"private-principal-never-export"}],"metrics":{name:{"full_enterprise_evidence_decisions":metric(all_refused=name=="P1"),
        "raw":{"accuracy":.99,"macro_f1":.98,"state_confusion_matrix":[[int(row==column)for column in range(6)]for row in range(6)]}}for name in summary.MODELS}}
    return report,training


class ResultSummaryTests(unittest.TestCase):
    def aggregate(self,report,training,**kwargs):return summary.aggregate(report,training,report_sha256="e"*64,training_sha256="f"*64,**kwargs)

    def test_known_unknown_support_and_refusal_denominators_are_preserved(self):
        report,training=fixture();result=self.aggregate(report,training)
        self.assertEqual((result["known_truth_windows"],result["unknown_truth_windows"]),(6,2))
        self.assertEqual(result["unknown_truth_fraction"],.25)
        self.assertEqual(result["state_support"],{q:1 for q in summary.STATES})
        self.assertEqual(result["full_enterprise_evidence_decisions"]["P2"]["coverage_known_truth"],2/3)
        self.assertEqual(result["full_enterprise_evidence_decisions"]["P2"]["state"]["correct_fraction_all_windows"],.5)
        self.assertEqual(result["full_enterprise_evidence_decisions"]["P2"]["state"]["accepted_accuracy_known_truth"],.75)
        self.assertIsNone(result["full_enterprise_evidence_decisions"]["P1"]["state"]["accepted_accuracy_known_truth"])
        self.assertNotIn("overall_coverage",result)
        self.assertEqual(result["predeclared_validation_policy"],training["decision_policy"])
        self.assertFalse(result["metrics_recomputed"]);self.assertFalse(result["confidence_intervals_computed"])

    def test_raw_never_substitutes_for_missing_full_gate_metrics(self):
        report,training=fixture();report["metrics"]["P2"].pop("full_enterprise_evidence_decisions")
        with self.assertRaisesRegex(ValueError,"raw fallback forbidden"):self.aggregate(report,training)
        report,training=fixture();report["enterprise_evidence_gates_applied"]=False
        with self.assertRaisesRegex(ValueError,"full-enterprise"):self.aggregate(report,training)

    def test_optional_raw_is_separate_and_does_not_change_full_runtime_figures_data(self):
        report,training=fixture();result=self.aggregate(report,training,include_raw=True)
        self.assertEqual(result["raw_before_enterprise_gates_separate"]["P2"]["accuracy"],.99)
        self.assertEqual(result["full_enterprise_evidence_decisions"]["P2"]["state"]["correct_fraction_all_windows"],.5)
        self.assertNotIn("raw_before_enterprise_gates_separate",self.aggregate(report,training))

    def test_no_identity_episode_or_truth_payload_is_exported(self):
        report,training=fixture();text=json.dumps(self.aggregate(report,training))
        self.assertNotIn("private-principal",text);self.assertNotIn("secret-person",text)
        self.assertNotIn("capture_id",text);self.assertNotIn("fit_inventory",text)
        self.assertIn("one shared emulated platform",text);self.assertIn("not live",text)

    def test_inconsistent_support_unknown_count_or_fit_digest_refused(self):
        for mutate in(lambda r,t:r.update(unknown_truth_windows=True),lambda r,t:r["metrics"]["P2"]["full_enterprise_evidence_decisions"]["state"]["per_state"][0].update(support=0),
                      lambda r,t:r.update(training_manifest_sha256="a"*64),lambda r,t:t.update(models_sha256="f"*64)):
            report,training=fixture();mutate(report,training)
            with self.assertRaises(ValueError):self.aggregate(report,training)

    def test_pinned_report_read_rejects_tamper_and_nonfinite_json(self):
        with tempfile.TemporaryDirectory()as directory:
            path=Path(directory).resolve()/"report.json";raw=b'{"value":1}';path.write_bytes(raw)
            self.assertEqual(summary.pinned(path,summary.sha(raw)),{"value":1})
            path.write_bytes(b'{"value":2}')
            with self.assertRaisesRegex(ValueError,"checksum"):summary.pinned(path,summary.sha(raw))
            with self.assertRaises(ValueError):summary.strict_json(b'{"value":NaN}')


if __name__=="__main__":unittest.main()
