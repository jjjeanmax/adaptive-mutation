"""Signed software-source fixtures, never real IAM/role or host attestation."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/corporate-cohort-v4"),
               str(LAB / "deployment/corporate-services-v4"), str(Path(__file__).parent)]
import public_context_v4 as mapper
import train_normal_reference_v4 as reference
import entity_runtime_v4 as runtime
import test_entity_runtime_v4 as API_fixture
import test_api_capture_admission_v3 as signed_API
import test_native_v3_proof as signed_native
from causal_windows_v3 import CausalAdmissionWindowsV3


def load(value):
    raw = mapper.canonical(value) + b"\n"
    return mapper.load_public_enrollment(raw, expected_raw_sha256=hashlib.sha256(raw).hexdigest())


def enrollment(windows, subjects):
    rows = [w.as_record() for w in windows]
    services = {}
    for row in rows:
        key = mapper.sha([row["source_family"], row["session_source_epoch"], row["target_scope_id"]])
        service, auth = mapper.SERVICE_CLASSES[row["source_family"]]
        services[key] = {"source_family": row["source_family"], "source_epoch": row["session_source_epoch"],
                         "target_scope_id": row["target_scope_id"], "service_class": service,
                         "authentication_mechanism": auth, "public_metadata_receipt_sha256": "a" * 64}
    return {"schema_version": 4, "kind": mapper.KIND, "enrollment_id": "public-software-IAM-fixture-v1",
            "reference_clock_id": rows[0]["reference_clock_id"],
            "available_at_reference_epoch": min(w["window_start_epoch"] for w in rows) - 1,
            "valid_until_reference_epoch": max(w["scheduled_decision_epoch"] for w in rows) + 100,
            "services": list(services.values()), "IAM_subjects": subjects}


def ingest_all(m, windows):
    decisions = sorted({w.as_record()["scheduled_decision_epoch"] for w in windows})
    for decision in decisions:
        m.observe_decision_batch([w for w in windows if w.as_record()["scheduled_decision_epoch"] == decision])


class PublicAPIContextV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signed_API.APICaptureAdmissionV3Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        signed_API.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.f = API_fixture.EntityRuntimeV4Tests("runTest")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        parent, batch, journal = self.f.prepared()
        self.projected = runtime.project(parent, API_full_source_pairs=[(batch, journal)])
        self.windows = list(self.projected.windows())
        self.pairs = list(zip(self.projected.observations(), self.windows))
        self.authed = next((o, w) for o, w in self.pairs if any(
            e["admission"]["origin_attribution"]["authentication_ref"] is not None for e in w.as_record()["activity"]))
        self.anonymous = next((o, w) for o, w in self.pairs if any(
            e["admission"]["payload"]["api_fact"]["status"] == 401 for e in w.as_record()["activity"]))
        item = self.authed[1].as_record()["activity"][0]["admission"]["payload"]["api_source_proof"]["assessment"]["http"]
        self.subject = {"subject_kind": "authorization_principal_id", "subject_identifier": item["principal_id"],
                        "registry_sha256": item["registry_sha256"], "directory_entry_uuid": "public-entry-uuid-fixture",
                        "business_role": "QA_admin_like", "public_metadata_receipt_sha256": "b" * 64}
        self.document = enrollment(self.windows, [self.subject])

    def make(self, value=None):
        m = mapper.PublicContextMapperV4(load(self.document if value is None else value))
        ingest_all(m, self.windows)
        return m

    def test_actual_auth_reference_maps_IAM_but_failed_attempt_does_not_assign_attempted_account_role(self):
        m = self.make()
        observed = m.map(*self.authed)
        self.assertEqual(observed["context"], {"service_class": "web_api", "authentication_class": "ldap_authenticated",
                                               "business_role": "QA_admin_like"})
        anonymous = m.map(*self.anonymous)
        self.assertEqual(anonymous["context"], {"service_class": "web_api", "authentication_class": "ldap_anonymous",
                                                "business_role": None})
        self.assertTrue(any(e["admission"]["payload"]["api_fact"]["authentication"]["attempted_account"] == "qa_a"
                            for e in self.anonymous[1].as_record()["activity"]
                            if e["admission"]["payload"]["api_fact"]["authentication"] is not None))
        self.assertEqual(reference.context(observed["context"]), observed["context"])
        self.assertFalse(observed["benign_intent_or_physical_agent_attested"])
        self.assertFalse(observed["source_or_model_authority_created"])

    def test_unenrolled_IAM_subject_stays_null_and_registry_alias_cannot_cross_authorities(self):
        for subjects in ([], [{**self.subject, "registry_sha256": "c" * 64}]):
            document = copy.deepcopy(self.document)
            document["IAM_subjects"] = subjects
            result = self.make(document).map(*self.authed)
            self.assertEqual(result["context"]["authentication_class"], "ldap_authenticated")
            self.assertIsNone(result["context"]["business_role"])
            self.assertIn("public_IAM_business_role_unresolved", result["reasons"])

    def test_missing_epoch_scope_future_metadata_or_other_clock_never_becomes_a_context(self):
        variants = []
        missing = copy.deepcopy(self.document)
        missing["services"][0]["source_epoch"]["producer_id"] = "different-public-producer"
        variants.append(missing)
        future = copy.deepcopy(self.document)
        future["available_at_reference_epoch"] = self.authed[1].as_record()["scheduled_decision_epoch"] + 1
        variants.append(future)
        clock = copy.deepcopy(self.document)
        clock["reference_clock_id"] = "different-reference-clock"
        variants.append(clock)
        for document in variants:
            self.assertEqual(self.make(document).map(*self.authed)["context"], dict.fromkeys(mapper.CONTEXT_FIELDS))

    def test_closed_schema_rejects_private_allocation_phase_load_and_nonpublic_business_labels(self):
        for field in ("allocation_role", "state_label", "phase", "assigned_RPS", "fixture_arm"):
            document = copy.deepcopy(self.document)
            document["IAM_subjects"][0][field] = "ignored-private-field"
            with self.assertRaisesRegex(mapper.ContextError, "closed_public_IAM"):
                load(document)
        document = copy.deepcopy(self.document)
        document["IAM_subjects"][0]["business_role"] = "benign"
        with self.assertRaisesRegex(mapper.ContextError, "public_DEV_business"):
            load(document)
        # Allowed opaque public metadata is not searched for private keywords.
        document = copy.deepcopy(self.document)
        document["enrollment_id"] = "public-phase-IAM-catalog"
        self.assertEqual(self.make(document).map(*self.authed)["context"]["business_role"], "QA_admin_like")

    def test_dict_or_other_genuine_window_cannot_rebind_observation_and_pin_is_checked(self):
        m = self.make()
        with self.assertRaisesRegex(mapper.ContextError, "genuine_reference"):
            m.map(self.authed[0].record(), self.authed[1])
        with self.assertRaisesRegex(mapper.ContextError, "feature_window_binding"):
            m.map(self.authed[0], self.anonymous[1])
        with self.assertRaisesRegex(mapper.ContextError, "genuine_causal_window"):
            m.observe_decision_batch([self.authed[1].as_record()])
        raw = mapper.canonical(self.document)
        with self.assertRaisesRegex(mapper.ContextError, "raw_pin"):
            mapper.load_public_enrollment(raw, expected_raw_sha256="0" * 64)
        with self.assertRaisesRegex(mapper.ContextError, "loaded_public_context"):
            mapper.PublicContextMapperV4(self.document)

    def test_duplicate_or_extra_service_and_duplicate_IAM_are_refused(self):
        for field in ("services", "IAM_subjects"):
            document = copy.deepcopy(self.document)
            document[field].append(copy.deepcopy(document[field][0]))
            with self.assertRaisesRegex(mapper.ContextError, "duplicate_public"):
                load(document)
        document = copy.deepcopy(self.document)
        document["services"][0]["HTTP_status"] = 200
        with self.assertRaisesRegex(mapper.ContextError, "closed_public_service"):
            load(document)


class PublicNativeContextV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signed_native.NativeV3ProofTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        signed_native.NativeV3ProofTests.tearDownClass()

    def setUp(self):
        self.f = signed_native.NativeV3ProofTests("runTest")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        batch = self.f.batch()
        self.admitted = signed_native.evidence.NativeV3AsOfAdmission(self.f.enrollment()).ingest(
            batch, admitted_at_epoch=signed_native.T + 3.1)

    def windows(self, *, include_lineage):
        cfg = self.f.profile["native_delegated_admission_v3"]
        scheduler = CausalAdmissionWindowsV3(run_id=cfg["run_id"], run_origin_epoch=cfg["run_origin_epoch"],
                                            reference_clock_id=cfg["reference_clock_id"], window_seconds=2.)
        for a in self.admitted:
            if include_lineage or a.authorized_record()["record_type"] == "activity":
                scheduler.ingest(a, pipeline_observed_epoch=signed_native.T + 3.2)
        return list(scheduler.advance(reference_epoch=signed_native.T + 4.))

    def project_child(self, windows):
        child = next(w for w in windows if w.as_record()["target_scope_id"] == "INTERNAL")
        proposal = reference.features.CausalFeatureProjectorV4().project(child)
        return reference.observation_from_pair(proposal, child), child

    def document(self, windows):
        return enrollment(windows, [{"subject_kind": "certificate_sha256", "subject_identifier": self.f.pins[role],
              "registry_sha256": None, "directory_entry_uuid": None, "business_role": business,
              "public_metadata_receipt_sha256": "d" * 64}
              for role, business in (("qa", "employee_like"), ("svc", "QA_admin_like"))])

    def test_genuine_joint_lineage_maps_origin_IAM_without_claiming_benign_or_physical_identity(self):
        windows = self.windows(include_lineage=True)
        m = mapper.PublicContextMapperV4(load(self.document(windows)))
        ingest_all(m, windows)
        result = m.map(*self.project_child(windows))
        self.assertEqual(result["context"], {"service_class": "native_session",
            "authentication_class": "mutual_TLS_authenticated", "business_role": "employee_like"})
        self.assertFalse(result["private_role_or_GT_used"])
        self.assertFalse(result["external_public_metadata_review_authenticated"])

    def test_child_service_certificate_does_not_inherit_parent_business_role_without_lineage(self):
        windows = self.windows(include_lineage=False)
        m = mapper.PublicContextMapperV4(load(self.document(windows)))
        ingest_all(m, windows)
        result = m.map(*self.project_child(windows))
        self.assertEqual(result["context"]["authentication_class"], "mutual_TLS_authenticated")
        self.assertIsNone(result["context"]["business_role"])


if __name__ == "__main__":
    unittest.main()
