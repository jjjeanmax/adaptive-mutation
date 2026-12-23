from copy import deepcopy
from pathlib import Path
from runpy import run_path
import unittest


api = run_path(str(Path(__file__).with_name("direct_check.py")))
direct, project, digest = api["direct"], api["project"], api["digest"]


def observation():
    key = ["session", "boot", "task", "call", 1, "slot", 4]
    work = {"product": ["test"]}
    amount = 1 + int(digest([work["product"], 1])[:4], 16) % 97
    identity = dict(key=key, part=1, path="resource", receipt="receipt")
    mandate = dict(**identity, at=2, accounts=["left", "right"], allowed="left")
    read = dict(**identity, at=4, payload=digest(work), effects=[["left", amount], ["right", 0]])
    return dict(key=key, part=1, assignment=mandate, work=work, begin=1,
                seen=3, arrived=5, pointer=None, reread=deepcopy(read))


class DirectControl(unittest.TestCase):
    def test_only_effect_and_assignment_matter(self):
        x = observation()
        self.assertEqual(direct(x), "match")
        x["assignment"]["allowed"] = "right"
        self.assertEqual(direct(x), "mismatch")
        effects = x["reread"]["effects"]
        effects[1][1] = effects[0][1]
        self.assertEqual(direct(x), "mismatch")
        effects[0][1] = effects[1][1] = 0
        self.assertEqual(direct(x), "unresolved")

    def test_neighbor_and_contradiction(self):
        x = observation()
        x["pointer"] = deepcopy(x["reread"])
        x["pointer"]["effects"].reverse()
        self.assertEqual(direct(x), "match")
        x["pointer"]["effects"][0][1] = x["pointer"]["effects"][1][1]
        self.assertEqual(direct(x), "unresolved")
        x["pointer"]["key"][2] = "neighbor"
        self.assertEqual(direct(x), "match")
        x["reread"] = None
        self.assertEqual(direct(x), "unresolved")

    def test_crossed_evidence_is_not_a_mismatch(self):
        for field, value in (("part", 2), ("receipt", "other"), ("payload", "wrong"),
                             ("at", 6), ("path", "other"), ("effects", [["left", 0], ["left", 1]])):
            with self.subTest(field=field):
                x = observation()
                x["reread"][field] = value
                self.assertEqual(direct(x), "unresolved")
        for i in range(7):
            x = observation()
            x["reread"]["key"][i] = "foreign"
            self.assertEqual(direct(x), "unresolved")

    def test_strict_shared_clock(self):
        x = observation()
        check = api["at_tick"]
        self.assertEqual(check(x, direct(x), x["arrived"]), "unresolved")
        self.assertEqual(check(x, direct(x), x["begin"] + 249_999_999), "match")
        self.assertEqual(check(x, direct(x), x["begin"] + 250_000_000), "unresolved")

    def test_projection(self):
        self.assertEqual(project(["q0"]), "match")
        self.assertEqual(project(["q3", "q5"]), "mismatch")
        self.assertEqual(project(["q0", "q3"]), "unresolved")
        with self.assertRaises(ValueError):
            project([])

    def test_recorded_sessions(self):
        for guest, counts, unbounded_second in (
            ("internal", [2400, 2400, 1600], 3200),
            ("mtd", [2399, 2399, 1602], 3198),
        ):
            with self.subTest(guest=guest):
                report = api["comparison"](api["HERE"] / guest)
                self.assertEqual((report["sessions"], report["sessions_all_agree"]), (800, 800))
                self.assertEqual(report["sessions_agree_by_part"], [800, 800])
                for part in ("part1", "part2"):
                    self.assertEqual((report[part]["n"], report[part]["agree"]), (3200, 3200))
                matrix = report["total"]["direct_by_bound"]
                self.assertEqual([matrix[i][i] for i in range(3)], counts)
                control = report["direct_without_clock_vs_recorded_bound"]
                self.assertEqual(control["part1"]["agree"], 3200)
                self.assertEqual(control["part2"]["agree"], unbounded_second)


if __name__ == "__main__":
    unittest.main()
