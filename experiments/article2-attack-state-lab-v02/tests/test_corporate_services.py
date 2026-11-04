"""Target observations must preserve authority without credentials or GT leakage."""
import importlib.util
import io
import json
from pathlib import Path
import secrets
import tempfile
import unittest
import uuid

from enterprise_context import build_windows
from eve_telemetry_ingest import ingest


SERVICE = Path(__file__).resolve().parents[1] / "deployment" / "corporate-services" / "corporate_api.py"
SPEC = importlib.util.spec_from_file_location("corporate_api", SERVICE)
api = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(api)


class Store:
    def __init__(self):
        self.sessions = {}

    def session(self, cookie, now):
        if cookie not in self.sessions:
            cookie = secrets.token_urlsafe(32)
            self.sessions[cookie] = (str(uuid.uuid4()), None)
        return (cookie, *self.sessions[cookie])

    def authenticate_session(self, old_token, principal, now):
        self.sessions.pop(old_token, None)
        token = secrets.token_urlsafe(32)
        self.sessions[token] = (str(uuid.uuid4()), principal)
        return (token, *self.sessions[token])

    def items(self, principal, identifier=None):
        items = [{"id": 1, "title": "alice-private"}] if principal == "alice" else [{"id": 2, "title": "bob-private"}]
        return items if identifier is None else [i for i in items if i["id"] == identifier]


def request(app, path="/api/session", method="GET", data=None, cookie=None, peer="10.10.10.10", forwarded="10.10.20.10"):
    raw = json.dumps(data).encode() if data is not None else b""
    environ = {"PATH_INFO": path, "REQUEST_METHOD": method, "REMOTE_ADDR": peer,
               "HTTP_X_FORWARDED_FOR": forwarded, "wsgi.input": io.BytesIO(raw),
               "CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/json"}
    if cookie:
        environ["HTTP_COOKIE"] = "lab02_session=" + cookie
    result = {}
    def start(status, headers):
        result.update(status=int(status.split()[0]), headers=dict(headers))
    result["body"] = json.loads(b"".join(app(environ, start)))
    header = result["headers"].get("Set-Cookie", "")
    result["cookie"] = header.split(";", 1)[0].partition("=")[2]
    return result


class CorporateServiceBoundaryTests(unittest.TestCase):
    def test_two_anonymous_requests_join_only_as_server_session_after_actual_ingestion(self):
        with tempfile.TemporaryDirectory() as directory:
            journal = api.Journal(directory)
            app = api.make_app(Store(), journal, clock=lambda: 1700000000.1)
            first = request(app)
            second = request(app, cookie=first["cookie"])
            self.assertEqual(first["status"], 200)
            self.assertEqual(second["cookie"], first["cookie"])
            root = Path(directory)
            identities = [json.loads(line) for line in (root / "api-bindings.jsonl").read_text().splitlines()]
            report = ingest([root / "api-access.jsonl"], root / "events.jsonl")
            events = [json.loads(line) for line in (root / "events.jsonl").read_text().splitlines()]
            windows = build_windows(events, identity_enrichment=identities, trusted_proxies=["10.10.10.10/32"])
            self.assertEqual(report["records"], 2)
            self.assertEqual(len(windows), 1)
            self.assertEqual(len(windows[0]["events"]), 2)
            self.assertEqual(windows[0]["correlation"]["basis"], "verified_server_session")
            self.assertTrue(windows[0]["correlation"]["entity_verified"])
            self.assertTrue(all(not e["source_context"]["identity_verified"] for e in windows[0]["events"]))

    def test_authentication_rotates_session_and_object_access_is_owner_scoped(self):
        with tempfile.TemporaryDirectory() as directory:
            app = api.make_app(Store(), api.Journal(directory),
                               authenticate=lambda username, password: username == "alice" and password == "private-pass")
            anonymous = request(app)
            login = request(app, "/api/login", "POST", {"username": "alice", "password": "private-pass"}, anonymous["cookie"])
            self.assertEqual(login["status"], 200)
            self.assertNotEqual(login["cookie"], anonymous["cookie"])
            allowed = request(app, "/api/items/1", cookie=login["cookie"])
            denied = request(app, "/api/items/2", cookie=login["cookie"])
            self.assertEqual(allowed["body"]["items"][0]["title"], "alice-private")
            self.assertEqual(denied["status"], 404)
            stale = request(app, "/api/items/1", cookie=anonymous["cookie"])
            self.assertEqual(stale["status"], 401)
            raw = "\n".join(path.read_text() for path in Path(directory).glob("*.jsonl"))
            self.assertNotIn("private-pass", raw)
            self.assertNotIn(login["cookie"], raw)
            self.assertNotIn(anonymous["cookie"], raw)
            identities = [json.loads(line) for line in (Path(directory) / "api-bindings.jsonl").read_text().splitlines()]
            authenticated = [i for i in identities if i.get("principal_id") == "alice"]
            self.assertEqual(len(authenticated), 3)
            self.assertTrue(all(i["source_context"] == {"identity_verified": True} for i in authenticated))

    def test_untrusted_peer_cannot_assert_proxy_or_authentication(self):
        with tempfile.TemporaryDirectory() as directory:
            def forbidden(*args):
                self.fail("Untrusted peer reached authentication")
            app = api.make_app(Store(), api.Journal(directory), authenticate=forbidden)
            result = request(app, "/api/login", "POST", {"username": "alice", "password": "unused"},
                             peer="10.10.20.10", forwarded="127.0.0.1")
            self.assertEqual(result["status"], 403)
            event = json.loads((Path(directory) / "api-access.jsonl").read_text())
            self.assertNotIn("http_x_forwarded_for", event)
            self.assertFalse((Path(directory) / "api-bindings.jsonl").exists())

    def test_identity_provider_failure_is_unavailable_and_does_not_leak_exception(self):
        with tempfile.TemporaryDirectory() as directory:
            def unavailable(*args):
                raise RuntimeError("password=exception-secret")
            app = api.make_app(Store(), api.Journal(directory), authenticate=unavailable)
            result = request(app, "/api/login", "POST", {"username": "alice", "password": "private-password"})
            self.assertEqual(result["status"], 503)
            raw = "\n".join(path.read_text() for path in Path(directory).glob("*.jsonl"))
            self.assertNotIn("private-password", raw)
            self.assertNotIn("exception-secret", raw)
            self.assertNotIn('"principal_id"', raw)
            self.assertNotIn('"identity_verified":true', raw)

    def test_client_request_ids_and_sessions_do_not_cross_target_observation_boundary(self):
        with tempfile.TemporaryDirectory() as directory:
            app = api.make_app(Store(), api.Journal(directory))
            result = request(app, cookie="client-claimed-session", forwarded="10.10.20.10, 127.0.0.1")
            self.assertEqual(result["status"], 200)
            self.assertNotEqual(result["cookie"], "client-claimed-session")
            raw = (Path(directory) / "api-access.jsonl").read_text()
            event = json.loads(raw)
            self.assertNotIn("http_x_forwarded_for", event)
            self.assertNotIn("client-claimed-session", raw)
            self.assertFalse({"scenario", "truth", "ground_truth", "q_true", "password", "token"} & set(event))


if __name__ == "__main__":
    unittest.main()
