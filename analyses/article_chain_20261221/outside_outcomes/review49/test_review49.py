import unittest
from pathlib import Path
from runpy import run_path


check = run_path(str(Path(__file__).with_name("verify.py")))


class Review49(unittest.TestCase):
    def setUp(self):
        self.data = check["load"]()

    def test_exact_revision_and_strict_cutoff(self):
        rows = check["compare"](self.data)
        self.assertEqual([r["prior"] for r in rows], [2, 2, 2, 1])
        self.assertEqual([r["selected"] for r in rows], [
            41326736535, 41328487626, 41336745076, 41338819534,
        ])
        self.assertEqual([r["lead_s"] for r in rows], [6369, 5141, 952, 55])
        self.assertEqual([r["time_only_pull"] for r in rows], [52, 51, 53, 54])
        self.assertEqual([r["excluded_offsets_s"] for r in rows], [[12], [8], [11], [9]])

    def test_equal_second_is_ineligible(self):
        run = next(r for r in self.data["runs"] if r[0] == 41335844676)
        run[3] = self.data["pulls"][0][3]
        self.assertEqual(check["compare"](self.data)[0]["excluded_offsets_s"], [0])

    def test_reject_unknown_revision(self):
        self.data["runs"][0][1] = "f" * 40
        with self.assertRaises(ValueError):
            check["compare"](self.data)

    def test_reject_out_of_order(self):
        self.data["runs"][0][3] = self.data["pulls"][0][2]
        with self.assertRaises(ValueError):
            check["compare"](self.data)


if __name__ == "__main__":
    unittest.main()
