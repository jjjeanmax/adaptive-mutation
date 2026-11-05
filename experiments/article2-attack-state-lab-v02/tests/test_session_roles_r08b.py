"""Independent whole-session roster admission, not measured benign truth."""
import copy
import unittest

import receipt_oracle_r08b as oracle
import test_receipt_oracle_r08b as source_tests


class FullSessionRoleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source_tests.AdmittedPublicEntityProjectionTests.setUpClass()
        cls.batch = source_tests.AdmittedPublicEntityProjectionTests.batch
        cls.windows_sha256 = oracle.sha(source_tests.AdmittedPublicEntityProjectionTests.windows)

    @classmethod
    def tearDownClass(cls):source_tests.AdmittedPublicEntityProjectionTests.tearDownClass()

    def setUp(self):
        from enterprise_features_r08b import entity_views
        self.views = entity_views(self.batch)
        origin = self.views[0]["run_start_epoch"];self.interval = {"start_epoch": origin, "end_epoch": origin+20}
        self.evidence = {"whole": b"externally reviewed whole-session designation software fixture",
                         "identity": b"reviewed actual issued-session roster software fixture",
                         "clock": b"reviewed actual acquisition bounds software fixture"}
        self.kinds = {"whole": "full_session_designation", "identity": "public_entity_binding", "clock": "source_clock_binding"}
        self.pins = {ref: oracle.sha(raw) for ref, raw in self.evidence.items()}
        grouped = {}
        for row in self.views:grouped.setdefault(oracle.ReviewedSessionRoles.key_for(row), []).append(row["sample_id"])
        sessions = [{**dict(zip(oracle._SESSION_FIELDS, key)), "role": "non_benign", "acquisition_interval": self.interval,
            "evidence_refs": ["whole", "clock"], "acquisition_evidence_ref": "clock", "observed_sample_ids": samples} for key, samples in grouped.items()]
        sessions.append({"public_entity_id": "entity-r08b-independently-reviewed-zero-observation", "server_session_id": "actual-roster-sid-with-no-model-observation",
            "target_scope_id": "DMZ", "reference_clock_id": self.views[0]["reference_clock_id"], "run_start_epoch": origin,
            "role": "confirmed_benign", "acquisition_interval": self.interval, "evidence_refs": ["whole", "identity", "clock"],
            "acquisition_evidence_ref": "clock", "observed_sample_ids": []})
        self.document = {"schema_version": 1, "kind": oracle.SESSION_ROLE_KIND, "protocol_sha256": oracle.PROTOCOL_SHA256,
            "windows_sha256": self.windows_sha256, "capture_id": "actual-fixture-capture", "reference_clock_id": self.views[0]["reference_clock_id"],
            "external_review_id": "independent-whole-session-software-review", "evidence_sha256": self.pins, "sessions": sessions}

    def load(self, document=None):
        raw = oracle.encoded(self.document if document is None else document)
        return oracle.load_reviewed_session_roles(raw, oracle.sha(raw), batch=self.batch, windows_sha256=self.windows_sha256,
            capture_id="actual-fixture-capture", independent_group="authoritative-actual-component", acquisition_interval=self.interval,
            evidence_bytes=self.evidence, independently_reviewed_evidence_pins=self.pins, evidence_kinds=self.kinds,
            external_review_id="independent-whole-session-software-review")

    def test_explicit_zero_observation_benign_roster_enters_authoritative_component(self):
        roles = self.load()
        zero = [row for row in roles.records if not row["observed_sample_ids"]]
        self.assertEqual(len(zero), 1);self.assertEqual(zero[0]["role"], "confirmed_benign")
        self.assertEqual(zero[0]["independent_group"], "authoritative-actual-component")
        self.assertEqual(roles.role_for(self.views[0]), "non_benign")
        self.assertFalse(roles.to_dict()["whole_behaviour_coverage_claimed"])

    def test_observed_q0_or_missing_roster_never_implies_whole_session_benign(self):
        unknown = oracle.unknown_session_roles(self.batch, independent_group="actual-component", acquisition_interval=self.interval,
            capture_id="capture", windows_sha256=self.windows_sha256)
        self.assertTrue(unknown.records);self.assertTrue(all(row["role"] == "unknown" for row in unknown.records))
        self.kinds["whole"] = "confirmed_benign_activity"
        with self.assertRaisesRegex(ValueError, "whole benign session"):self.load()

    def test_zero_observation_identity_acquisition_and_exact_samples_required(self):
        for mutation in ("zero_identity", "clock", "sample", "group", "interval"):
            with self.subTest(mutation=mutation):
                document = copy.deepcopy(self.document)
                if mutation == "zero_identity":document["sessions"][-1]["evidence_refs"].remove("identity")
                elif mutation == "clock":document["sessions"][0]["acquisition_evidence_ref"] = "whole"
                elif mutation == "sample":document["sessions"][0]["observed_sample_ids"] = []
                elif mutation == "group":document["sessions"][0]["independent_group"] = "invented-independent-group"
                else:document["sessions"][0]["acquisition_interval"] = {"start_epoch": self.interval["start_epoch"], "end_epoch": self.interval["start_epoch"]+.1}
                with self.assertRaises(ValueError):self.load(document)

    def test_duplicate_roster_cannot_manufacture_independent_campaigns(self):
        roles = self.load()
        with self.assertRaisesRegex(ValueError, "multiple campaign"):oracle.merge_session_roles([roles, roles])
        with self.assertRaises(ValueError):oracle.ReviewedSessionRoles([], [])

    def test_roles_immutable_and_detached(self):
        roles = self.load();copy_of_records = roles.records;copy_of_records[0]["role"] = "confirmed_benign"
        self.assertEqual(roles.role_for(self.views[0]), "non_benign")
        with self.assertRaises(AttributeError):roles._raw = b"{}"

    def test_failed_or_plan_full_session_proof_cannot_become_known(self):
        self.evidence["whole"] = oracle.encoded({"kind": "operator_control_not_observation", "status": "failed"})
        self.pins["whole"] = oracle.sha(self.evidence["whole"])
        with self.assertRaisesRegex(ValueError, "whole benign session"):self.load()


if __name__ == "__main__":unittest.main()
