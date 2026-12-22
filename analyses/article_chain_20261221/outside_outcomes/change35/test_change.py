from copy import deepcopy
from unittest import TestCase

from check import audit, table
from signals import read, evaluate, totals, PILOT


class PublicRecords(TestCase):
    def setUp(self):
        self.data = read("signals.json")
        self.later = read("later.json")
        self.rows = {r["pr"]:r for r in self.data["rows"]}

    def signal(self,n):
        return next(r for r in evaluate(self.data) if r["pr"]==n)

    def test_registered_counts(self):
        linked = audit(self.data,self.later)
        self.assertEqual(totals(linked),dict(n=17,owner=14,exception=2,approved_check=14,
                                              supported=16,both=0))
        self.assertEqual(table(linked),{("owner","accepted"):11,("owner","missing"):3,
                                        ("exception","reported"):2,("missing","missing"):1})
        rest = [r for r in linked if r["pr"] not in PILOT]
        self.assertEqual(totals(rest)["exception"],0)
        self.assertEqual(sum(r["accepted"] for r in rest),9)

    def test_exact_revision_and_strict_boundary(self):
        row = self.rows[152]
        approval = row["owner"][0]
        approval["version"] = self.rows[131]["head"]
        self.assertFalse(self.signal(152)["owner"])
        approval.update(version=row["head"],updated=row["merged"])
        self.assertFalse(self.signal(152)["owner"])
        self.assertFalse(self.signal(152)["supported"])

    def test_latest_conflict_and_late_record(self):
        row = self.rows[162]
        check = row["checks"][0]
        row["checks"].append(dict(check,id=1,state="pending"))
        self.assertFalse(self.signal(162)["exception"])
        row["checks"][1]["at"] = row["merged"]
        self.assertTrue(self.signal(162)["exception"])
        self.rows[169]["merged"] = check["at"]
        self.assertFalse(self.signal(162)["exception"])

    def test_superseded_exception_and_policy_expiry(self):
        self.assertFalse(self.signal(174)["exception"])
        self.assertTrue(self.signal(174)["owner"])
        self.data["policy"]["end"] = self.rows[162]["merged"]
        self.assertFalse(self.signal(162)["exception"])

    def test_one_link_for_three_requests(self):
        group = [r for r in audit(self.data,self.later) if r["pr"] in (129,131,132)]
        self.assertEqual([r["pr"] for r in group if r["accepted"]],[131])
        original = evaluate(self.data)
        next(e for e in self.later["events"] if e["pr"]==131)["merge"] = "0"*40
        self.assertFalse(next(r for r in audit(self.data,self.later) if r["pr"]==131)["accepted"])
        self.assertEqual(evaluate(self.data),original)

    def test_no_late_records_and_no_ambiguous_revision(self):
        copy = deepcopy(self.later)
        copy["events"].clear()
        self.assertFalse(any(r["accepted"] or r["reported"] for r in audit(self.data,copy)))
        self.rows[131]["head"] = self.rows[162]["head"][:7]+"0"*33
        self.assertFalse(next(r for r in audit(self.data,self.later) if r["pr"]==162)["reported"])

    def test_duplicate_evidence(self):
        self.rows[131]["owner"].append(self.rows[131]["owner"][0])
        with self.assertRaises(ValueError):
            evaluate(self.data)
