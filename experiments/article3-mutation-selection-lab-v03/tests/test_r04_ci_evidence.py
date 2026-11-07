"""The CI evidence report is descriptive and reproduces the stored cells (dry run on a saved pilot as a stand-in)."""
import sys
import unittest
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "tools"))

import r04_ci_evidence as ev  # noqa: E402

PILOT = LAB / "results" / "r04" / "pilot02_eps0.0"


class ReportTests(unittest.TestCase):
    def test_report_on_a_saved_pilot(self):
        text = ev.report(PILOT)
        self.assertIn("| PI_phase_minus_Prule | 3 | 0 | 7 | 0 | 10 | 3 | 0.300 (0.067–0.652) | совпадает |", text)
        self.assertIn("| PI_phase | 14 | 10 | 0 | 2 |", text)
        self.assertIn("| pi_phase | 98 | 266 | 98 | 0 (—) | 28 (benign_phase: 14; incomparable: 14) | 14 | 4 | 2 (pstate: 2) | 2 |", text)
        self.assertIn("Зарегистрированный план при наблюдённой частоте 0.300", text)
        self.assertIn("Отчёт описательный", text)
        self.assertEqual(ev.find_series_dir(PILOT), PILOT)

    def test_missing_series_dir_is_refused(self):
        with self.assertRaises(SystemExit):
            ev.find_series_dir(LAB / "tools")


if __name__ == "__main__":
    unittest.main()
