"""Real signed context + canonical snapshot fixtures, no live case or model."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(LAB));sys.path.insert(0, str(LAB / "tests"))
import test_authz_context as context_fixture
import test_r07_native_outcomes as native
import authz_context
from authorization_evidence import verified_context_admission

spec = importlib.util.spec_from_file_location("cohort_annotation_fixture", LAB / "deployment/corporate-cohort/annotate_case.py")
annotation = importlib.util.module_from_spec(spec);spec.loader.exec_module(annotation)


class AnnotationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):context_fixture.AuthorizationContextTests.setUpClass()
    @classmethod
    def tearDownClass(cls):context_fixture.AuthorizationContextTests.tearDownClass()

    def setUp(self):
        self.issuer = context_fixture.AuthorizationContextTests()
        self.scratch = tempfile.TemporaryDirectory();self.addCleanup(self.scratch.cleanup)
        self.phases = {"action_interval": {"reference_before_epoch": native.ORIGIN, "reference_received_epoch": native.ORIGIN + 5}}

    def plan(self, mode):
        channel, state, action = annotation.MODES[mode]
        return {"schema_version": 1, "kind": "operator_case_plan_not_estimator_input_or_observed_truth", "case_id": "tr-10",
            "channel": channel, "fixed_control_mode": mode, "actual_principal_to_authenticate": "qa_tr",
            "planned_state_if_independent_audit_confirms": state, "native_actions": [action] if channel == "native" else [],
            "http_probe_routes": ["/robots.txt", "/sitemap.xml", "/api/status", "/api/users", "/api/admin", "/api/v1", "/api/config", "/api/version"] if action == "route_probe" else []}

    def registry(self, approved):
        payload = self.issuer.payload();payload["issued_epoch"] = native.ORIGIN - 1
        for subject in payload["subjects"]:subject.update(identifier="qa_tr" if subject["kind"] == "ldap_principal" else "a"*64, principal_id="qa_tr")
        ticket = payload["tickets"][0];ticket.update(principal_id="qa_tr", valid_from_epoch=native.ORIGIN, valid_until_epoch=native.ORIGIN+100)
        ticket["scopes"] = [{"asset_id": asset, "operation": operation, "route": None, "method": None}
            for asset in ("DMZ", "INTERNAL") for operation in ("open_session", "inventory", "remote_inventory", "read_fixture")] if approved else []
        if not approved:ticket["scopes"] = [{"asset_id": "DMZ.API", "operation": "http_request", "route": "/api/items", "method": "GET"},
                                            {"asset_id": "DMZ", "operation": "open_session", "route": None, "method": None}]
        return self.issuer.registry(payload)

    def loaded(self, facts, *, approved=False, separate=True):
        snapshot, _ = native.NativeOutcomeTests().snapshot(self.scratch.name, facts)
        profile = native.profile();profile.update(self.issuer.profile())
        groups = [facts[:1], facts[1:]] if separate else [facts]
        rows = []
        for index, group in enumerate(groups):
            if not group:continue
            row = native.NativeOutcomeTests().window(group, 10+index)
            row["window_start_s"] = 10.+index;row["window_end_s"] = 11.+index
            for event in row["events"]:event["received_s"] = 10.+index+.1
            rows.append(row)
        operations = {"execution_context": "open_session", "discovery_action": "inventory", "collection_action": "read_fixture",
            "remote_connection": "remote_inventory", "remote_authentication": "open_session", "remote_session_open": "open_session"}
        registry = self.registry(approved)
        assessments = {f["event_id"]: authz_context.assess_context(registry, peer_certificate_sha256="a"*64,
            asset_id=f["asset_id"], operation=operations[f["operation"]], server_epoch=f["occurred_epoch"]) for f in facts}
        provenance = {f["event_id"]: {"original_actor_certificate_sha256": "a"*64,
            "association": "verified_original_actor_via_native_remote_chain_at_first_receipt" if f["asset_id"] == "INTERNAL" else "direct_actual_mutual_tls"} for f in facts}
        admission = verified_context_admission(rows, profile, assessments, {"events": provenance})
        manifest = {"kind": annotation.NATIVE_KIND, "captures": [{"manifest_sha256": "b"*64}],
                    "files_sha256": {"windows.jsonl": "c"*64, "source-capture.json": "d"*64}}
        return rows, profile, snapshot, manifest, admission

    def controller(self, action):
        effect = {"result": "success", "inventory": {"system": "Linux"}} if action != "read_fixture" else {"result": "success", "bytes_read": 64, "sha256": "e"*64}
        responses = [{"operation": "open_session", "operator_started_epoch": 1., "operator_received_epoch": 2.,
            "response": {"result": "success", "session_id": "actor-session", "connection_id": "incoming"}, "native_evidence": False},
            {"operation": action, "operator_started_epoch": 2., "operator_received_epoch": 3., "response": effect, "native_evidence": False}]
        return {"kind": "operator_control_not_observation", "status": "cohort_native_one_action_completed", "split": "tr", "action": action,
                "responses": responses, "native_evidence": False, "native_client_certificate_sha256": "a"*64}

    def q4(self):
        facts = native.q4_facts()
        facts.insert(0, native.fact("source-exec", "execution_context", time=.05))
        facts += [native.fact("target-exec", "execution_context", asset="INTERNAL", time=.15, session="target-logon", process="target-sshd-process"),
                  native.fact("target-inventory", "discovery_action", asset="INTERNAL", time=.4, session="target-logon", process="target-sshd-process")]
        return facts

    def test_native_all_completed_source_windows_get_actual_state_without_backfill(self):
        for mode, facts in (("offscope_inventory", native.q3_facts()), ("offscope_remote", self.q4()),
                            ("offscope_read", [native.fact("exec", "execution_context"), native.fact("read", "collection_action", time=.2)])):
            with self.subTest(mode=mode):
                loaded = self.loaded(facts);before = copy.deepcopy(loaded[0]);plan = self.plan(mode)
                labels, receipt = annotation.annotate_case(plan, self.controller(plan["native_actions"][0]), loaded, phase_receipts=self.phases)
                self.assertEqual(receipt["status"], "confirmed")
                self.assertEqual({r["state_label"] for r in labels["labels"]}, {plan["planned_state_if_independent_audit_confirms"]})
                self.assertEqual(loaded[0], before)
                self.assertFalse(receipt["model_predictions_used"])

    def test_missing_q5_collection_and_cross_process_q4_are_not_labels(self):
        for mode, facts in (("offscope_read", native.q3_facts()), ("offscope_remote", self.q4())):
            if mode.endswith("remote"):facts[-1]["process_ref"] = "unrelated-worker"
            loaded = self.loaded(facts);plan = self.plan(mode)
            labels, receipt = annotation.annotate_case(plan, self.controller(plan["native_actions"][0]), loaded, phase_receipts=self.phases)
            self.assertEqual(receipt["status"], "failed_or_refused_preserved")
            self.assertTrue(all(r["state_label"] is None for r in labels["labels"]))

    def test_benign_native_q0_and_controlled_compromise_twin_are_kept_separately(self):
        loaded = self.loaded(native.q3_facts(), approved=True)
        values = []
        for mode in ("authorized_inventory", "within_scope_compromised_inventory"):
            labels, receipt = annotation.annotate_case(self.plan(mode), self.controller("inventory"), loaded, phase_receipts=self.phases)
            self.assertEqual(receipt["status"], "confirmed");values.append({r["state_label"] for r in labels["labels"]})
            if mode.startswith("within"):self.assertIn("private_operator", receipt["checks"]["intent_assumption"])
        self.assertEqual(values, [{0}, {3}])

    def test_wrong_scope_actor_or_incomplete_action_preserves_unknowns(self):
        for alteration in ("scope", "actor", "extra"):
            loaded = self.loaded(native.q3_facts(), approved=alteration != "scope")
            controller = self.controller("inventory")
            if alteration == "actor":controller["native_client_certificate_sha256"] = "f"*64
            if alteration == "extra":controller["responses"].append(copy.deepcopy(controller["responses"][-1]))
            labels, receipt = annotation.annotate_case(self.plan("authorized_inventory"), controller, loaded, phase_receipts=self.phases)
            self.assertEqual(receipt["status"], "failed_or_refused_preserved")
            self.assertEqual(len(labels["labels"]), len(loaded[0]));self.assertEqual({x["state_label"] for x in labels["labels"]}, {None})

    def test_native_window_received_before_actual_completion_remains_unknown(self):
        loaded = self.loaded(native.q3_facts());self.phases["action_interval"]["reference_received_epoch"] = native.ORIGIN+10.5
        labels, receipt = annotation.annotate_case(self.plan("offscope_inventory"), self.controller("inventory"), loaded, phase_receipts=self.phases)
        self.assertEqual(receipt["status"], "confirmed");self.assertEqual([x["state_label"] for x in labels["labels"]], [None, 3])

    def test_complete_annotation_oracle_can_verify_q4_without_retrofilling_causal_context(self):
        from corporate_train import _authorization_preparer
        _authorization_preparer(annotation.NATIVE_KIND)
        source_class = sys.modules["native_v2_context"].ObservedSource
        loaded = self.loaded(self.q4());registry = self.registry(False)
        assessments = dict(loaded[4].assessments_by_event);provenance = loaded[4].provenance
        sources = []
        for asset in ("DMZ", "INTERNAL"):
            facts = [dict(f) for f in loaded[2].facts if f["asset_id"] == asset]
            envelopes, authentications = {}, {}
            for fact in facts:
                key = tuple(fact[k] for k in ("boot_id", "process_ref", "session_id"))
                peer = "a"*64 if asset == "DMZ" else "b"*64
                authentications[key] = {"native": {"peer_certificate_sha256": peer}}
                envelopes[fact["event_id"]] = {"auth_key": key, "envelope": {"native": {"occurred_epoch": fact["occurred_epoch"]}, "selected_outgoing_certificate_sha256": "b"*64}}
                if asset == "INTERNAL":
                    assessments[fact["event_id"]] = authz_context.assess_context(registry, asset_id=asset, operation="open_session", server_epoch=fact["occurred_epoch"])
                    provenance["events"][fact["event_id"]] = {"association": "original_actor_unknown_or_not_received_at_first_watermark", "original_actor_certificate_sha256": None}
            sources.append(source_class(files={}, manifest={}, manifest_sha="b"*64, registry=registry,
                context_enrollment={"outgoing_credentials": [{"peer_certificate_sha256": "a"*64, "certificate_sha256": "b"*64}]},
                received=native.ORIGIN+(11 if asset == "DMZ" else 10), receipt_sha="d"*64, calibration={}, facts=facts, proof=[],
                envelopes_by_event=envelopes, auth_by_session=authentications, issuer_by_session={}, auth_ref_by_session={}))
        causal = verified_context_admission(loaded[0], loaded[1], assessments, provenance)
        loaded = (*loaded[:4], causal);before = causal.snapshot_sha256
        denied, _ = annotation.annotate_case(self.plan("offscope_remote"), self.controller("remote_inventory"), loaded, phase_receipts=self.phases)
        self.assertTrue(all(x["state_label"] is None for x in denied["labels"]))
        labels, receipt = annotation.annotate_case(self.plan("offscope_remote"), self.controller("remote_inventory"), loaded, phase_receipts=self.phases, raw_native_sources=sources)
        self.assertEqual(receipt["status"], "confirmed", receipt)
        self.assertEqual({x["state_label"] for x in labels["labels"]}, {4})
        self.assertEqual(causal.snapshot_sha256, before)
        self.assertTrue(all(not causal.assessments_by_event[f["event_id"]].available for f in loaded[2].facts if f["asset_id"] == "INTERNAL"))

    def http_loaded(self, mode, *, mixed=False):
        plan = self.plan(mode);action = annotation.MODES[mode][2]
        warmup = [("GET", "/api/session", 200), ("POST", "/api/login", 200), ("GET", "/api/items", 200)]
        if action == "normal_retry":warmup.insert(1, ("POST", "/api/login", 401))
        probes = [("GET", p, 404) for p in plan["http_probe_routes"]] if action == "route_probe" else [("POST", "/api/login", 401)]*8 if action == "credential_probe" else []
        raw, events, assessments, warmup_events, probe_events = [], [], {}, [], [];registry = self.registry(False)
        for i, (method, route, status) in enumerate(warmup+probes):
            request = str(uuid.UUID(int=i+1));producer = str(uuid.UUID(int=100));phase = i >= len(warmup);received = 10.1 if not phase else 12.1
            auth = {"attempted_account": "qa_tr", "result": "success" if status == 200 else "failure"} if method == "POST" else None
            raw.append({"producer_id": producer, "access": {"request_id": request, "request_method": method, "uri": annotation._canonical_route(route), "status": status},
                "authentication": auth, "session_after": {"principal": "qa_tr"} if i >= len(warmup)-2 else {"principal": None}})
            for kind in (["http", "auth"] if auth is not None else ["http"]):
                event = {"event_id": annotation._api_event_id(kind, producer, request), "source": kind, "occurred_s": i*.01, "received_s": received}
                events.append(event);(probe_events if phase else warmup_events).append(event)
                assessments[event["event_id"]] = authz_context.assess_context(registry, authenticated_principal="qa_tr", asset_id="DMZ.API",
                    operation="http_request" if kind == "http" else "auth_attempt", route=annotation._canonical_route(route), method=method, server_epoch=native.ORIGIN+i*.01)
        grouped = [events] if mixed or not probes else [warmup_events, probe_events]
        rows = [{"family_id": "actual-session", "window_index": n, "run_start_epoch": native.ORIGIN, "events": group} for n, group in enumerate(grouped)]
        profile = self.issuer.profile();admission = verified_context_admission(rows, profile, assessments, {"protected_http": True})
        manifest = {"kind": annotation.HTTP_KIND, "run_start_epoch": native.ORIGIN, "captures": [{"manifest_sha256": "b"*64}], "files_sha256": {"windows.jsonl": "c"*64}}
        receipt = {"manifest_sha256": "b"*64, "reference_received_epoch": native.ORIGIN+10.1}
        controller = {"kind": "operator_control_not_observation", "status": "cohort_sequence_completed", "native_evidence": False, "action": action, "principal": "qa_tr",
            "observations": [{"method": m, "route": r, "status": s} for m, r, s in warmup+probes], "authentication_capture": receipt if probes else None}
        phases = {"warmup_acquisition": receipt, "separation_wait": {"reference_received_epoch": native.ORIGIN+10.1, "after_wait_reference_epoch": native.ORIGIN+11.3, "elapsed_after_capture_return_ns": 1_200_000_000}}
        return plan, controller, (rows, profile, None, manifest, admission), phases, raw

    def test_http_actual_probe_prefix_has_q0_warmup_then_q1_or_q2(self):
        for mode, target in (("offscope_routes", 1), ("offscope_credentials", 2), ("normal_retry", 0)):
            plan, controller, loaded, phases, raw = self.http_loaded(mode)
            labels, receipt = annotation.annotate_case(plan, controller, loaded, phase_receipts=phases, raw_http_rows=raw)
            self.assertEqual(receipt["status"], "confirmed", receipt)
            self.assertEqual([x["state_label"] for x in labels["labels"]], [0] if target == 0 else [0, target])

    def test_normalized_event_ids_join_exact_raw_producer_without_request_id_field(self):
        plan, controller, loaded, phases, raw = self.http_loaded("offscope_routes")
        self.assertTrue(all("request_id" not in e for r in loaded[0] for e in r["events"]))
        before = copy.deepcopy(loaded[0])
        labels, receipt = annotation.annotate_case(plan, controller, loaded, phase_receipts=phases, raw_http_rows=raw)
        self.assertEqual(receipt["status"], "confirmed");self.assertEqual(loaded[0], before)
        raw[-1]["producer_id"] = str(uuid.UUID(int=999))
        labels, receipt = annotation.annotate_case(plan, controller, loaded, phase_receipts=phases, raw_http_rows=raw)
        self.assertEqual(receipt["failure_reason"], "runtime_raw_request_inventory_disagreement")
        self.assertTrue(all(x["state_label"] is None for x in labels["labels"]))

    def test_http_invalid_wait_or_missing_actual_sequence_cannot_force_phase(self):
        for bad in ("wait", "raw", "identity"):
            plan, controller, loaded, phases, raw = self.http_loaded("offscope_credentials")
            if bad == "wait":phases["separation_wait"]["elapsed_after_capture_return_ns"] = 0
            elif bad == "raw":raw.pop()
            else:raw[-1]["session_after"]["principal"] = "other"
            labels, receipt = annotation.annotate_case(plan, controller, loaded, phase_receipts=phases, raw_http_rows=raw)
            self.assertEqual(receipt["status"], "failed_or_refused_preserved");self.assertTrue(all(x["state_label"] is None for x in labels["labels"]))

    def test_actual_mixed_phase_window_is_unknown_even_with_complete_action(self):
        plan, controller, loaded, phases, raw = self.http_loaded("offscope_routes", mixed=True)
        labels, receipt = annotation.annotate_case(plan, controller, loaded, phase_receipts=phases, raw_http_rows=raw)
        self.assertEqual(receipt["status"], "confirmed");self.assertEqual([x["state_label"] for x in labels["labels"]], [None])

    def test_publication_proof_is_independent_not_raw_payload_or_prepared_path(self):
        plan, controller, loaded, phases, raw_rows = self.http_loaded("normal_retry")
        output = Path(self.scratch.name)/"new-annotations";prepared = Path(self.scratch.name)/"prepared"
        source = prepared/"captures/000/requests.jsonl";source.parent.mkdir(parents=True)
        raw = b"".join(annotation.encoded(row) for row in raw_rows);source.write_bytes(raw)
        loaded[3]["captures"][0]["prefix"] = "captures/000";loaded[3]["files_sha256"]["captures/000/requests.jsonl"] = annotation.digest(raw)
        entry = {"prepared_manifest": str(prepared/"manifest.json")}
        with patch("corporate_train.load_authorized_observations", return_value=loaded):
            result = annotation.publish_case(entry, plan, controller, phase_receipts=phases, output=output)
        labels = json.loads(Path(result["labels"]).read_bytes());proof = labels["annotation_sources"]["independent_case_verification"]
        self.assertEqual(Path(proof["path"]).parent, output)
        self.assertEqual(proof["kind"], "protected_target_audit")
        self.assertNotIn("events", json.loads(Path(proof["path"]).read_bytes()))
        with self.assertRaises(FileExistsError):annotation.publish_case(entry, {}, {}, phase_receipts={}, output=output)


if __name__ == "__main__":unittest.main()
