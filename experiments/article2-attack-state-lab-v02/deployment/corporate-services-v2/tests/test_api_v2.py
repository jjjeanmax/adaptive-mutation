"""Artificial temporary source fixtures; never a measured run or quality metric."""
import base64
import copy
from http.cookies import SimpleCookie
import importlib.util
import io
import json
from pathlib import Path, PureWindowsPath
import secrets
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))
import api_contract as c
import corporate_api_v2 as api
import capture_observations_v2 as capture
import stage_release

# Avoid the native preparer with the same filename in another deployment tree.
_spec = importlib.util.spec_from_file_location("api_v2_prepare_windows", HERE / "prepare_windows.py")
prep = importlib.util.module_from_spec(_spec);_spec.loader.exec_module(prep)
from authorization_evidence import admit_authorization_windows


class Store:
    def __init__(self):self.cookies = {}
    def session(self, cookie, now):
        if cookie not in self.cookies:
            cookie = secrets.token_urlsafe(32)
            self.cookies[cookie] = (str(uuid.uuid4()), None)
        return cookie, *self.cookies[cookie]
    def authenticate_session(self, old, principal, now):
        self.cookies.pop(old, None)
        token = secrets.token_urlsafe(32);self.cookies[token] = (str(uuid.uuid4()), principal)
        return token, *self.cookies[token]
    def items(self, principal, identifier=None):return [{"id": 1, "title": "fixture"}]


class Journal:
    def __init__(self):self.rows = []
    def append(self, name, row):
        if name != "requests.jsonl":raise AssertionError("legacy log was written")
        self.rows.append(copy.deepcopy(row))


class V2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory();cls.root = Path(cls.scratch.name).resolve()
        cls.openssl = c.authz._openssl(None)
        subprocess.run([cls.openssl, "genpkey", "-algorithm", "ED25519", "-out", str(cls.root / "issuer.key")], check=True, capture_output=True)
        subprocess.run([cls.openssl, "pkey", "-in", str(cls.root / "issuer.key"), "-pubout", "-out", str(cls.root / "issuer.pub")], check=True, capture_output=True)
        cls.public = (cls.root / "issuer.pub").read_bytes();cls.pin = c.digest(cls.public)
    @classmethod
    def tearDownClass(cls):cls.scratch.cleanup()

    def setUp(self):
        scopes = [{"asset_id": c.ASSET, "operation": "auth_attempt", "route": "/api/login", "method": "POST"}]
        scopes += [{"asset_id": c.ASSET, "operation": "http_request", "route": c.canonical_route(path), "method": method}
                   for path, method in [("/api/login", "POST"), ("/api/session", "GET"), ("/api/items", "GET")]]
        payload = {"schema_version": 1, "registry_id": "fixture-registry", "issuer_id": "independent-fixture-authority",
            "issued_epoch": 99., "subjects": [{"kind": "ldap_principal", "identifier": "qa_a", "principal_id": "qa_a",
                "principal_type": "tester", "allowlisted": True}],
            "tickets": [{"ticket_id": "fixture-permit", "issuer_id": "independent-fixture-authority", "principal_id": "qa_a",
                "valid_from_epoch": 100., "valid_until_epoch": 1000., "status": "approved", "scopes": scopes}]}
        message = self.root / "message";message.write_bytes(c.authz.canonical_payload(payload))
        subprocess.run([self.openssl, "pkeyutl", "-sign", "-rawin", "-inkey", str(self.root / "issuer.key"),
            "-in", str(message), "-out", str(self.root / "signature")], check=True, capture_output=True)
        self.registry_raw = c.encode({"payload": payload, "signature_base64": base64.b64encode((self.root / "signature").read_bytes()).decode()})
        self.registry = c.authz.verify_registry(self.registry_raw, self.public, expected_issuer=payload["issuer_id"], expected_public_key_sha256=self.pin)
        self.pins = {"producer_sources": api.source_hashes(), "capture_source_sha256": c.digest(Path(capture.__file__).read_bytes())}
        self.meta = {"schema_version": 2, "revision": c.REVISION, "case_id": str(uuid.uuid4()), "producer_id": str(uuid.uuid4()),
            "pid": 123, "boot_id": str(uuid.uuid4()), "created_epoch": 100., "source_sha256": self.pins["producer_sources"],
            "registry_sha256": self.registry.registry_sha256, "public_key_sha256": self.pin, "issuer_id": payload["issuer_id"]}
        self.journal, self.store, self.tick = Journal(), Store(), 100.
        def clock():self.tick += .01;return self.tick
        self.app = api.make_app(self.store, self.journal, self.registry, self.meta,
            authenticate=lambda username, password: username in {"qa_a", "unregistered"} and password == "fixture-correct", clock=clock)

    def request(self, path="/api/session", *, method="GET", body=None, cookie=None, **headers):
        raw = b"" if body is None else c.encode(body)
        environ = {"PATH_INFO": path, "REQUEST_METHOD": method, "REMOTE_ADDR": c.PROXY, "CONTENT_TYPE": "application/json",
            "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw), **headers}
        if cookie:environ["HTTP_COOKIE"] = "lab02_session=" + cookie
        response = {}
        def start(status, values):response.update(status=status, headers=values)
        response["body"] = b"".join(self.app(environ, start))
        for key, value in response["headers"]:
            if key == "Set-Cookie":
                parsed = SimpleCookie();parsed.load(value);response["cookie"] = parsed["lab02_session"].value
        return response

    def login(self, principal="qa_a", cookie=None):
        return self.request("/api/login", method="POST", body={"username": principal, "password": "fixture-correct"}, cookie=cookie)

    def replay(self, rows=None):
        return c.admit_rows(self.journal.rows if rows is None else rows, self.meta, self.registry, expected_sources=self.pins["producer_sources"])

    def capture_fixture(self, directory, *, receive=205., rows=None):
        rows = self.journal.rows if rows is None else rows
        payloads = {"producer.json": c.encode(self.meta) + b"\n", "requests.jsonl": b"".join(c.encode(row) + b"\n" for row in rows),
            "registry.json": self.registry_raw, "issuer.pub": self.public}
        reply = {"schema_version": 2, "kind": "readonly_api_authorization_source_snapshot_v2", "producer": self.meta, "pins": self.pins,
            "unit": capture.UNIT, "source_directory": (capture.LOG_PARENT / self.meta["case_id"] / self.meta["producer_id"]).as_posix(),
            "dropped_incomplete_tail_bytes": 0, "files_base64": {name: base64.b64encode(raw).decode() for name, raw in payloads.items()}}
        timing = {"send_wall_ns": int((receive - .01) * 1e9), "receive_wall_ns": int(receive * 1e9),
                  "send_monotonic_ns": int((receive - .01 - 190) * 1e9), "receive_monotonic_ns": int((receive - 190) * 1e9)}
        sample_epochs = [receive - 4, receive - 3, receive - 2, receive + 1, receive + 2, receive + 3]
        samples = [{"send_wall_ns": int(epoch * 1e9), "receive_wall_ns": int(epoch * 1e9) + 2000000,
                    "send_monotonic_ns": int((epoch - 190) * 1e9), "receive_monotonic_ns": int((epoch - 190) * 1e9) + 2000000,
                    "target_wall_ns": int((epoch + 1) * 1e9) + 1000000, "target_monotonic_ns": int((epoch - 99) * 1e9) + 1000000} for epoch in sample_epochs]
        digest = capture.write_snapshot(directory, reply, timing, samples, {capture.SOC: "SHA256:" + "a"*43, capture.TARGET: "SHA256:" + "b"*43})
        return {"directory": str(directory), "manifest_sha256": digest}

    def preparation(self, root, captures):
        profile = {"native_authorization_contract": {"schema_version": 1, "mode": c.authz.DUAL_USE_MODE,
                    "issuer_id": self.meta["issuer_id"], "public_key_sha256": self.pin}, "require_verified_entity": True}
        profile_path = root / "profile-input.json";profile_path.write_bytes(c.encode(profile))
        specification = {"schema_version": 2, "kind": prep.INPUT_KIND, "profile": str(profile_path), "profile_sha256": c.digest(profile_path.read_bytes()),
            "issuer_id": self.meta["issuer_id"], "public_key_sha256": self.pin, "reference_epoch": 90., "source_pins": self.pins, "captures": captures}
        path = root / "index.json";path.write_bytes(c.encode(specification))
        return path, c.digest(path.read_bytes())

    def test_real_store_returned_sid_and_ldap_rotation_are_replayed(self):
        first = self.request();login = self.login(cookie=first["cookie"])
        self.request("/api/items", cookie=login["cookie"])
        admitted = self.replay();self.assertEqual(len(admitted), 3)
        self.assertNotEqual(self.journal.rows[0]["session_after"]["session_id"], self.journal.rows[1]["session_after"]["session_id"])
        self.assertTrue(admitted[-1][1]["http"].source_context["identity_verified"])
        self.assertTrue(admitted[-1][1]["http"].source_context["scope_match"])

    def test_eight_negative_credentials_keep_actual_qa_source(self):
        login = self.login();sid = self.journal.rows[-1]["session_after"]["session_id"]
        for index in range(8):
            self.request("/api/login", method="POST", body={"username": "other_" + str(index), "password": "fixture-wrong"}, cookie=login["cookie"])
        admitted = self.replay()
        for row, contexts in admitted[1:]:
            self.assertEqual(row["session_after"]["session_id"], sid)
            self.assertEqual(row["session_after"]["principal"], "qa_a")
            self.assertEqual(row["authentication"]["result"], "failure")
            self.assertNotEqual(row["authentication"]["attempted_account"], "qa_a")
            self.assertTrue(contexts["auth"].source_context["identity_verified"])
            self.assertTrue(contexts["auth"].source_context["approved_ticket_active"])

    def test_anonymous_failed_target_is_only_object_no_identity(self):
        self.request("/api/login", method="POST", body={"username": "qa_a", "password": "fixture-wrong"})
        row, contexts = self.replay()[0]
        self.assertIsNone(row["session_after"]["principal"])
        self.assertFalse(contexts["auth"].source_context["identity_verified"])

    def test_legacy_cookie_does_not_import_unchecked_principal(self):
        old = secrets.token_urlsafe(32);self.store.cookies[old] = (str(uuid.uuid4()), "qa_a")
        response = self.request(cookie=old)
        self.assertNotEqual(response["cookie"], old)
        self.assertIsNone(self.replay()[0][0]["session_after"]["principal"])

    def test_header_claims_and_extra_login_fields_cannot_set_authority(self):
        self.request(HTTP_X_AUTHZ_IDENTITY="qa_a", HTTP_X_APPROVED="true", HTTP_X_ROLE="tester")
        self.assertFalse(self.replay()[0][1]["http"].source_context["identity_verified"])
        response = self.request("/api/login", method="POST", body={"username": "qa_a", "password": "fixture-correct", "authorized": True})
        self.assertTrue(response["status"].startswith("400"))
        self.assertIsNone(self.journal.rows[-1]["authentication"])

    def test_raw_unknown_route_is_hashed_and_scope_is_exact(self):
        login = self.login();self.request("/api/private-secret-opaque", cookie=login["cookie"])
        row, contexts = self.replay()[-1]
        self.assertEqual(row["access"]["uri"], c.canonical_route("/api/private-secret-opaque"))
        self.assertNotIn(b"private-secret", c.encode(row))
        self.assertFalse(contexts["http"].source_context["scope_match"])

    def test_tampered_context_attempted_identity_reorder_and_future_proof_refused(self):
        login = self.login();self.request(cookie=login["cookie"])
        variants = []
        rows = copy.deepcopy(self.journal.rows);rows[-1]["authorization"]["http"]["source_context"]["managed_device"] = True;variants.append(rows)
        rows = copy.deepcopy(self.journal.rows);rows[-1]["session_after"]["principal"] = "other";variants.append(rows)
        variants.append(list(reversed(self.journal.rows)))
        variants.append(self.journal.rows[1:])
        rows = copy.deepcopy(self.journal.rows);rows[0]["session_after"]["authentication_ref"] = "future";variants.append(rows)
        for rows in variants:
            with self.subTest(rows=len(rows)), self.assertRaises(ValueError):self.replay(rows)

    def test_prepare_reload_is_typed_selfcontained_and_raw_times_preserved(self):
        login = self.login();self.request("/api/items", cookie=login["cookie"])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();entry = self.capture_fixture(root / "capture")
            path, pin = self.preparation(root, [entry]);output = root / "prepared"
            result = prep.prepare(path, pin, output)
            windows, profile, native, manifest, admission = prep.load_prepared(output, result["manifest_sha256"], expected_windows_sha256=result["windows_sha256"])
            self.assertIsNone(native);self.assertEqual(manifest["event_count"], 3)
            self.assertTrue(admit_authorization_windows(windows, profile, admission)["applicable"])
            self.assertEqual(set(admission.assessments_by_event), {e["event_id"] for w in windows for e in w["events"]})
            for window in windows:
                self.assertEqual(window["run_start_epoch"], 90.)
                for event in window["events"]:self.assertEqual(event["received_s"], 115.)
            context = next(e["source_context"] for w in windows for e in w["events"] if e["source_context"]["identity_verified"])
            self.assertTrue(context["scope_match"])
            source = (output / "captures/000/requests.jsonl").read_bytes()
            self.assertEqual(source, (root / "capture/requests.jsonl").read_bytes())
            self.assertNotIn(b"fixture-correct", source);self.assertNotIn(login["cookie"].encode(), source)

    def test_unregistered_ldap_success_kept_raw_but_not_promoted(self):
        self.login("unregistered")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();entry = self.capture_fixture(root / "capture")
            path, pin = self.preparation(root, [entry]);result = prep.prepare(path, pin, root / "prepared")
            windows, _, _, _, admission = prep.load_prepared(root / "prepared", result["manifest_sha256"])
            self.assertEqual(self.journal.rows[0]["session_after"]["principal"], "unregistered")
            self.assertEqual(self.journal.rows[0]["authentication"]["result"], "success")
            self.assertTrue(all(not e["source_context"]["identity_verified"] for w in windows for e in w["events"]))
            self.assertTrue(all(not a.available for a in admission.assessments_by_event.values()))

    def test_original_first_receipt_remains_when_later_prefix_grows(self):
        login = self.login()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();first = self.capture_fixture(root / "first", receive=205.)
            self.request("/api/items", cookie=login["cookie"])
            second = self.capture_fixture(root / "second", receive=210.)
            path, pin = self.preparation(root, [first, second]);result = prep.prepare(path, pin, root / "prepared")
            windows, *_ = prep.load_prepared(root / "prepared", result["manifest_sha256"])
            self.assertEqual(sorted(e["received_s"] for w in windows for e in w["events"]), [115., 115., 120.])

    def test_tamper_reserved_inventory_receipt_signature_and_extra_payload_fail(self):
        self.login()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();entry = self.capture_fixture(root / "capture")
            path, pin = self.preparation(root, [entry]);result = prep.prepare(path, pin, root / "prepared")
            prepared = root / "prepared"
            with self.assertRaises(ValueError):prep.load_prepared(prepared, result["manifest_sha256"], expected_inventory={})
            (prepared / "unexpected.json").write_bytes(b"{}")
            with self.assertRaises(ValueError):prep.load_prepared(prepared, result["manifest_sha256"])
            (prepared / "unexpected.json").unlink()
            raw = (root / "capture/manifest.json").read_bytes();manifest = c.strict_json(raw)
            manifest["reference_received_epoch"] += 1
            changed = c.encode(manifest);(root / "capture/manifest.json").write_bytes(changed)
            with self.assertRaises(ValueError):prep.load_capture(root / "capture", c.digest(changed), source_pins=self.pins, issuer_id=self.meta["issuer_id"], public_key_sha256=self.pin)
            changed_registry = c.strict_json(self.registry_raw);changed_registry["payload"]["subjects"][0]["allowlisted"] = False
            with self.assertRaises(ValueError):c.authz.verify_registry(c.encode(changed_registry), self.public, expected_issuer=self.meta["issuer_id"], expected_public_key_sha256=self.pin)

    def test_shared_reference_epoch_no_clamping_and_mixed_case_refused(self):
        self.login()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve();first = self.capture_fixture(root / "first")
            path, pin = self.preparation(root, [first]);specification = c.strict_json(path.read_bytes())
            specification["reference_epoch"] = 500.
            with self.assertRaises(ValueError):prep.assemble(specification)
            self.meta["case_id"] = str(uuid.uuid4())
            second = self.capture_fixture(root / "second", receive=210.)
            specification["reference_epoch"] = 90.;specification["captures"].append(second)
            with self.assertRaises(ValueError):prep.assemble(specification)

    def test_acquisition_clock_samples_must_bracket_exact_receipt(self):
        self.login()
        with tempfile.TemporaryDirectory() as directory:
            entry = self.capture_fixture(Path(directory).resolve() / "capture")
            manifest = c.strict_json((Path(entry["directory"]) / "manifest.json").read_bytes())
            samples = copy.deepcopy(manifest["clock_samples"])
            samples[3]["send_wall_ns"] = manifest["operator_timing"]["receive_wall_ns"] - 1
            with self.assertRaises(ValueError):capture.validate_acquisition(samples, manifest["operator_timing"])

    def test_release_staging_preserves_exact_base_and_never_generates_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory).resolve() / "release"
            manifest = stage_release.stage(output)
            self.assertFalse(manifest["activated"]);self.assertFalse(manifest["credentials_included"])
            self.assertEqual(c.digest((output / "release-v2/corporate_api_base.py").read_bytes()), c.BASE_SHA256)
            self.assertFalse(any(".key" in name for name in manifest["files_sha256"]))
            unit = (output / "units/lab02-api-v2.service").read_text()
            self.assertIn("Requires=lab02-guest-boundary-verify.service lab02-db.service lab02-ldap.service", unit)
            self.assertIn("StateDirectory=lab02-api-v2", unit)
            self.assertIn("ReadWritePaths=/var/lib/lab02-api-v2", unit)
            self.assertEqual(capture.LOG_PARENT.as_posix(), "/var/lib/lab02-api-v2")
            with self.assertRaises(ValueError):stage_release.stage(output)

    def test_windows_operator_sends_exact_posix_collector_argv_without_path_loss(self):
        with patch.object(capture, "RELEASE", PureWindowsPath(r"\opt\lab02-services-v2\release-v2")):
            command = capture.remote_snapshot_command(self.meta["case_id"], self.meta["producer_id"], self.pins)
        argv = shlex.split(command)
        self.assertEqual(argv[:5], ["sudo", "-n", "/usr/bin/python3", "-B", "/opt/lab02-services-v2/release-v2/capture_observations_v2.py"])
        self.assertEqual(argv[5:10], ["--remote-read", "--case-id", self.meta["case_id"], "--producer-id", self.meta["producer_id"]])
        self.assertEqual(c.strict_json(base64.b64decode(argv[-1], validate=True)), self.pins)
        self.assertNotIn("\\", argv[4])


if __name__ == "__main__":unittest.main()
