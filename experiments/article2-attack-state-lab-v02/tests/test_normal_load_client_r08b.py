"""Normal client schedule/lifecycle fixtures; no live network or credentials."""
import importlib.util
import json
from pathlib import Path
import random
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

PATH = Path(__file__).resolve().parents[1]/"deployment/continuous-native-r08b/normal_load_client.py"
SPEC = importlib.util.spec_from_file_location("normal_client_fixture_r08b", PATH)
client = importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(client)


class Clock:
    def __init__(self):self.now = 0.
    def monotonic(self):return self.now
    def monotonic_ns(self):return round(self.now*1e9)
    def time(self):return 1000+self.now
    def sleep(self, delay):self.now += delay


class Journal:
    def __init__(self):self.rows = []
    def record(self, row):self.rows.append(row)


class Response:
    def __init__(self, status=200, body=b"synthetic-fixture-cookie-secret"):
        self.status_code = status;self.body = body;self.closed = False
    def iter_content(self, size):yield self.body
    def close(self):self.closed = True


class Session:
    def __init__(self, fail_login=False):self.calls = [];self.responses = [];self.closed = False;self.mounts = [];self.fail_login = fail_login
    def mount(self, prefix, adapter):self.mounts.append((prefix, adapter))
    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        response = Response(401 if self.fail_login and method == "POST" else 200);self.responses.append(response)
        return response
    def close(self):self.closed = True


class Adapter:
    def __init__(self, *, max_retries, **kwargs):self.max_retries = SimpleNamespace(total=max_retries)


class NormalLoadClientTests(unittest.TestCase):
    def setUp(self):
        # Linux target supplies requests; this offline host needs no package or network.
        adapters = SimpleNamespace(HTTPAdapter=Adapter)
        self.modules = patch.dict("sys.modules", {"requests": SimpleNamespace(adapters=adapters), "requests.adapters": adapters})
        self.modules.start();self.addCleanup(self.modules.stop)

    def test_frozen_rate_order_and_slow_requests_skip_busy_slots_without_catchup(self):
        rates = [1, 5, 20]*3;random.Random(20261105).shuffle(rates)
        self.assertEqual(tuple(rates), client.RATES)
        clock = Clock();journal = Journal();sends = []
        def request(session, method, route, journal, **kwargs):
            sends.append((kwargs["slot"], clock.now, route));clock.now += .4
        with patch.object(client, "time", clock), patch.object(client, "_request", side_effect=request):
            client._run_browser(0, 20, 20, 0, 1, object(), journal, 1)
        self.assertEqual([(slot, round(now, 6)) for slot, now, _ in sends], [(0, 0.), (10, .5)])
        self.assertEqual([row["slot"] for row in journal.rows], [5, 15])
        self.assertTrue(all(row["result"] == "skipped_busy_slot" for row in journal.rows))
        self.assertTrue(all(route in client.ROUTES for _, _, route in sends))

    def test_no_request_after_finish_and_fast_requests_wait_for_original_slots(self):
        clock = Clock();journal = Journal();sent = []
        def request(*args, **kwargs):sent.append(clock.now);clock.now += .01
        with patch.object(client, "time", clock), patch.object(client, "_request", side_effect=request):
            client._run_browser(0, 20, 20, 0, 1, object(), journal, 1)
        self.assertEqual(sent, [0., .25, .5, .75])
        clock.now = 2;sent.clear()
        with patch.object(client, "time", clock), patch.object(client, "_request", side_effect=request):
            client._run_browser(0, 20, 20, 0, 1, object(), journal, 1)
        self.assertFalse(sent);self.assertEqual(len(journal.rows), 4)

    def test_blocks_open_new_five_sessions_close_every_response_and_hide_secrets(self):
        clock = Clock();journal = Journal();created = [];gates = [];files = []
        def factory():
            session = Session();created.append(session);return session
        def gate(run, block):
            gates.append(block)
            self.assertEqual(sum(len(s.calls) for s in created), 15*block)
        with patch.object(client, "time", clock), patch.object(client, "_create", side_effect=lambda path, raw: files.append(raw)):
            for block in (1, 2):client.run_block(Path("unused"), journal, block, 1, "synthetic-password-secret", duration_s=.1, session_factory=factory, gate=gate)
        self.assertEqual(len(created), 10);self.assertEqual(gates, [1, 2])
        self.assertTrue(all(s.closed and not s.trust_env and s.verify == str(client.CA) for s in created))
        for session in created:
            self.assertEqual([method for method, _, _ in session.calls], ["GET", "POST", "GET"])
            self.assertTrue(all(response.closed for response in session.responses))
            self.assertTrue(all(args["allow_redirects"] is False and args["timeout"] == (2, 3) for _, _, args in session.calls))
            self.assertTrue(all(adapter.max_retries.total == 0 for _, adapter in session.mounts))
        saved = json.dumps(journal.rows)+b"".join(files).decode()
        self.assertNotIn("synthetic-password-secret", saved);self.assertNotIn("synthetic-fixture-cookie-secret", saved)

    def test_login_failure_closes_session_without_retry_or_gate(self):
        session = Session(fail_login=True);journal = Journal();gate = Mock()
        with self.assertRaisesRegex(RuntimeError, "authentication failed"):
            client.run_block(Path("unused"), journal, 1, 1, "synthetic-password-secret", duration_s=.1, session_factory=lambda: session, gate=gate)
        self.assertTrue(session.closed);self.assertEqual(sum(method == "POST" for method, _, _ in session.calls), 1);gate.assert_not_called()

    def test_transport_error_message_and_oversize_body_never_enter_journal(self):
        journal = Journal()
        session = SimpleNamespace(request=Mock(side_effect=RuntimeError("synthetic-password-secret synthetic-cookie-secret")))
        self.assertEqual(client._request(session, "GET", "/api/items", journal, block=1, browser=0, phase="measurement"), (False, None))
        response = Response(body=b"x"*262145);session.request = Mock(return_value=response)
        self.assertEqual(client._request(session, "GET", "/api/items", journal, block=1, browser=0, phase="measurement"), (False, 200))
        self.assertTrue(response.closed)
        self.assertEqual([row["error_type"] for row in journal.rows], ["RuntimeError", "ValueError"])
        self.assertNotIn("synthetic-password-secret", json.dumps(journal.rows));self.assertNotIn("synthetic-cookie-secret", json.dumps(journal.rows))


if __name__ == "__main__":unittest.main()
