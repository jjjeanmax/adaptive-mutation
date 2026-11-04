import unittest
import numpy as np
from external_ctu_idseval import calibrate_benign_threshold

class ExternalBenignCalibrationTests(unittest.TestCase):
    def test_insufficient_independent_support_fails_closed(self):
        result=calibrate_benign_threshold([0.1,0.2,0.3,0.4],target_fpr=0.01,min_windows=100)
        self.assertFalse(result["calibrated"])
        self.assertEqual(result["threshold"],1.000001)
        self.assertIsNone(result["observed_fpr"])

    def test_tied_scores_respect_empirical_fpr_bound(self):
        scores=np.asarray([0.1]*90+[0.2]*10)
        result=calibrate_benign_threshold(scores,target_fpr=0.05,min_windows=100)
        self.assertTrue(result["calibrated"])
        self.assertLessEqual(result["observed_fpr"],0.05)

if __name__=="__main__":
    unittest.main()
