import unittest
import numpy as np
from external_ctu_idseval import calibrate_benign_threshold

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
