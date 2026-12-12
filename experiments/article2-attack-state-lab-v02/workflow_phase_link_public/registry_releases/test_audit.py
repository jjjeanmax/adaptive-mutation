import unittest

from .audit import collect


class ReleaseAuditTests(unittest.TestCase):
    def setUp(self):
        pairs = [("0.7.29", "0.7.30"), ("0.8.0", "0.8.1"), ("1.0.0", "1.0.1")]
        times = {}
        findings = []
        for affected, fixed in pairs:
            times[affected] = "2021-10-22T12:15:00Z"
            times[fixed] = "2021-10-22T16:20:00Z"
            findings.append({"package": {"ecosystem": "npm", "name": "ua-parser-js"},
                             "vulnerable_version_range": "= " + affected,
                             "first_patched_version": fixed})
        self.registry = {"name": "ua-parser-js", "time": times}
        self.advisory = {"ghsa_id": "GHSA-pjwm-rvh2-c87w", "vulnerabilities": findings}
        self.incident = self.statement(949742904, "2021-10-22T15:00:00Z",
            "published some compromised packages (0.7.29, 0.8.0, 1.0.0), see 2.0.0")
        self.recovery = self.statement(949795517, "2021-10-22T16:41:06Z",
            "> 0.7.30, 0.8.1, 1.0.1\nDone. Thanks for the suggestion!")

    @staticmethod
    def statement(comment, time, body):
        return {"id": comment, "created_at": time, "updated_at": time, "body": body,
                "user": {"login": "faisalman"}, "author_association": "OWNER"}

    def audit(self):
        return collect(self.registry, self.advisory, self.incident, self.recovery)

    def test_explicit_attestations_and_publication_records(self):
        self.assertEqual(len(self.audit()["pairs"]), 3)

    def test_differing_reference_lists(self):
        self.recovery["body"] = self.recovery["body"].replace("0.8.1", "0.8.2")
        with self.assertRaisesRegex(ValueError, "same releases"):
            self.audit()

    def test_registry_entry_required(self):
        del self.registry["time"]["0.8.1"]
        with self.assertRaises(KeyError):
            self.audit()

    def test_later_edit_cannot_be_backdated(self):
        self.incident["updated_at"] = self.recovery["created_at"]
        with self.assertRaisesRegex(ValueError, "re-review"):
            self.audit()

    def test_confirmation_must_follow_recovery(self):
        self.registry["time"]["0.8.1"] = "2021-10-22T19:00:00Z"
        with self.assertRaisesRegex(ValueError, "out of order"):
            self.audit()
