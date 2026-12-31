import unittest
import hashlib
import io
import json
import tempfile
import zipfile
from urllib.error import HTTPError
from pathlib import Path
from unittest.mock import patch
import numpy as np
from external_ctu_idseval import (FEATURES,EXPECTED_ARCHIVE_SHA256,calibrate_benign_threshold,
    ensure_archive,evaluate,held_out_fpr_assessment,load_archive,verify_archive)

class ExternalBenignCalibrationTests(unittest.TestCase):
    def test_insufficient_independent_support_fails_closed(self):
        result=calibrate_benign_threshold([0.1,0.2,0.3,0.4],target_fpr=0.01,min_windows=100)
        self.assertFalse(result["calibrated"])
        self.assertEqual(result["threshold"],1.000001)
        self.assertIsNone(result["observed_fpr"])

    def test_per_source_group_threshold_is_conservative(self):
        scores=np.asarray([0.1]*98+[0.9]*2+[0.2]*90+[0.8]*10)
        groups=np.asarray(["src-a"]*100+["src-b"]*100)
        result=calibrate_benign_threshold(scores,target_fpr=0.05,min_windows=100,
            group_ids=groups,min_group_windows=20)
        self.assertTrue(result["calibrated"])
        self.assertLessEqual(max(result["per_group_fpr"].values()),0.05)
        self.assertEqual(result["method"],"max of pooled and per-source-group empirical thresholds")

    def test_tied_scores_respect_empirical_fpr_bound(self):
        scores=np.asarray([0.1]*90+[0.2]*10)
        result=calibrate_benign_threshold(scores,target_fpr=0.05,min_windows=100)
        self.assertTrue(result["calibrated"])
        self.assertLessEqual(result["observed_fpr"],0.05)

    def test_small_source_group_does_not_discard_supported_groups(self):
        scores=[0.1]*100+[0.2]*100+[0.99]*5
        result=calibrate_benign_threshold(scores,target_fpr=0.05,
            group_ids=["a"]*100+["b"]*100+["small"]*5)
        self.assertTrue(result["calibrated"])
        self.assertEqual(result["eligible_source_groups"],2)
        self.assertEqual(result["excluded_small_source_groups"],1)
        self.assertEqual(set(result["per_group_fpr"]),{"a","b"})

    def test_one_supported_group_is_not_independent_calibration(self):
        result=calibrate_benign_threshold([0.1]*100+[0.2]*5,
            group_ids=["a"]*100+["small"]*5)
        self.assertFalse(result["calibrated"])
        self.assertEqual(result["eligible_source_groups"],1)

    def test_held_out_target_exceeded_is_not_calibration_success(self):
        result=held_out_fpr_assessment(fp=3,tn=97,target_fpr=0.01)
        self.assertEqual(result["observed_fpr"],0.03)
        self.assertFalse(result["target_met"])
        self.assertEqual(result["status"],"target_exceeded")
        self.assertTrue(held_out_fpr_assessment(1,99,0.01)["target_met"])
        self.assertIsNone(held_out_fpr_assessment(0,0,0.01)["target_met"])

    def test_archive_digest_checked_for_cached_archive_before_parsing(self):
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/"cached.zip"
            archive.write_bytes(b"unexpected cached dataset")
            actual=hashlib.sha256(archive.read_bytes()).hexdigest()
            self.assertEqual(verify_archive(archive,actual),actual)
            with patch("external_ctu_idseval.urllib.request.urlopen") as download:
                with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
                    ensure_archive(archive,download=True)
                download.assert_not_called()
            with patch("external_ctu_idseval.load_archive") as parse:
                with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
                    evaluate(archive,Path(d)/"report.json")
                parse.assert_not_called()

    def test_retry_temporary_gateway_error_preserves_archive_verification(self):
        error=HTTPError('https://example.invalid/',504,'timeout',{},None)
        with tempfile.TemporaryDirectory() as d, patch('external_ctu_idseval.time.sleep') as wait:
            archive=Path(d)/'archive.zip'
            with patch('external_ctu_idseval.urllib.request.urlopen',
                       side_effect=[error,io.BytesIO(b'corrupt')]) as request:
                with self.assertRaisesRegex(ValueError,'SHA-256 mismatch'):
                    ensure_archive(archive,download=True)
            self.assertEqual(request.call_count,2)
            wait.assert_called_once_with(2)
            self.assertEqual(list(Path(d).iterdir()),[])

    def test_never_retry_missing_or_forbidden_and_bound_gateway_retries(self):
        for code, attempts in ((403,1),(404,1),(500,3),(501,1),(502,3),(503,3),(504,3)):
            errors=[HTTPError('https://example.invalid/',code,'failure',{},None) for _ in range(attempts)]
            with tempfile.TemporaryDirectory() as d, patch('external_ctu_idseval.time.sleep') as wait:
                with patch('external_ctu_idseval.urllib.request.urlopen',side_effect=errors) as request:
                    with self.assertRaises(HTTPError):
                        ensure_archive(Path(d)/'archive.zip',download=True)
                self.assertEqual(request.call_count,attempts)
                self.assertEqual(wait.call_count,attempts-1)
                self.assertEqual(list(Path(d).iterdir()),[])

    def test_bad_download_is_not_published_as_cached_archive(self):
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/"ctu.zip"
            with patch("external_ctu_idseval.urllib.request.urlopen",return_value=io.BytesIO(b"bad download")):
                with self.assertRaisesRegex(ValueError,"SHA-256 mismatch"):
                    ensure_archive(archive,download=True)
            self.assertFalse(archive.exists())
            self.assertEqual(list(Path(d).glob("*.part")),[])

    def test_archive_members_use_portable_temporary_files(self):
        log="#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tlabel\n0\t10.0.0.1\t10.0.0.2\t443\tBenign\n"
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/"fixture.zip"
            with zipfile.ZipFile(archive,"w") as z:
                for i in range(3):z.writestr(f"nested/capture-{i}.log",log)
            rows,stats,mixed=load_archive(archive)
            self.assertEqual(len(rows),3)
            self.assertEqual(len(stats),3)
            self.assertEqual(mixed,0)

    def test_duplicate_capture_basenames_are_rejected(self):
        log="#fields\tts\tid.orig_h\tid.resp_h\tid.resp_p\tlabel\n0\t10.0.0.1\t10.0.0.2\t443\tBenign\n"
        with tempfile.TemporaryDirectory() as d:
            archive=Path(d)/"fixture.zip"
            with zipfile.ZipFile(archive,"w") as z:
                z.writestr("one/same.log",log)
                z.writestr("two/same.log",log)
            with self.assertRaisesRegex(ValueError,"duplicate capture filename"):
                load_archive(archive)

    def test_evaluation_reports_test_fpr_without_retuning_threshold(self):
        groups=np.asarray([f"source-{i}" for i in range(8)],dtype=object)
        np.random.default_rng(20261104).shuffle(groups)
        test_groups=set(groups[6:])
        def row(capture,group,label,score):
            features={name:0.0 for name in FEATURES}
            features[FEATURES[0]]=score
            return {"capture":capture,"source_group":group,"label":label,"features":features}
        rows=[row("benign",g,0,0.9 if g in test_groups else 0.2)
              for g in sorted(groups) for _ in range(60)]
        rows += [row(c,"attacker",1,0.9) for c in ("attack-a","attack-b") for _ in range(10)]
        stats={"benign":{"benign":480,"malicious":0},
               "attack-a":{"benign":0,"malicious":10},"attack-b":{"benign":0,"malicious":10}}
        class FixedScores:
            def fit(self,x,y):return self
            def predict_proba(self,x):return np.column_stack([1-x[:,0],x[:,0]])
        with tempfile.TemporaryDirectory() as d, \
             patch("external_ctu_idseval.verify_archive",return_value=EXPECTED_ARCHIVE_SHA256), \
             patch("external_ctu_idseval.load_archive",return_value=(rows,stats,0)), \
             patch("external_ctu_idseval.make_pipeline",side_effect=lambda *a:FixedScores()):
            result=evaluate(Path(d)/"fixture.zip",Path(d)/"report.json")
            self.assertFalse(result["held_out_fpr_target_met"])
            self.assertEqual(result["evaluation_status"],"held_out_fpr_target_not_met")
            self.assertEqual(result["calibration_design"]["source_group_overlap"],0)
            self.assertEqual(result["held_out_fpr_assessment"]["observed_fpr"],1.0)
            for fold in result["folds"]:
                calibrated=fold["benign_calibrated"]
                self.assertTrue(calibrated["calibration"]["calibrated"])
                self.assertEqual(calibrated["calibration"]["observed_calibration_fpr"],0.0)
                self.assertEqual(calibrated["threshold"],float(np.nextafter(0.2,np.inf)))
                self.assertFalse(calibrated["held_out_fpr_assessment"]["target_met"])


    def test_real_zeek_log_maps_to_observation_without_ground_truth(self):
        import tempfile
        from pathlib import Path
        from eve_telemetry_ingest import ingest
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/"conn.log"
            fields=["ts","id.orig_h","id.resp_h","id.resp_p","proto","service","conn_state","orig_bytes","resp_bytes","uid"]
            values=["1700000000.0","10.0.20.5","10.0.30.10","443","tcp","ssl","SF","100","200","C1"]
            src.write_text("#fields\t"+"\t".join(fields)+"\n"+"\t".join(values)+"\n")
            out=Path(d)/"observations.jsonl"
            meta=ingest([src],out)
            row=__import__("json").loads(out.read_text().strip())
            self.assertEqual(meta["records"],1)
            self.assertEqual(row["source"],"flow")
            self.assertEqual(row["target"],"10.0.30.10:port-443")
            self.assertNotIn("state_label",row)
            self.assertNotIn("attack_ids",row)

    def test_real_nginx_json_maps_to_http_observation(self):
        import tempfile,json
        from pathlib import Path
        from eve_telemetry_ingest import ingest
        with tempfile.TemporaryDirectory() as d:
            src=Path(d)/"access.jsonl"
            src.write_text(json.dumps({"time":"2026-11-04T01:00:00Z","remote_addr":"10.0.20.8",
              "uri":"/api/v1/items?id=3","request_method":"GET","status":200,
              "host":"api.corp","request_id":"r1","body_bytes_sent":42,"request_time":0.02})+"\n")
            out=Path(d)/"observations.jsonl"
            ingest([src],out)
            row=json.loads(out.read_text().strip())
            self.assertEqual(row["source"],"http")
            self.assertEqual(row["route"],"/api/v1/items")
            self.assertEqual(row["status"],200)
            self.assertNotIn("scenario",row)

if __name__=="__main__":
    unittest.main()
