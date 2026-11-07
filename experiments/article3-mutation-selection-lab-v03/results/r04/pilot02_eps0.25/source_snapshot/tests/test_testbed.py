import json
import threading
import unittest

from testbed import Testbed, request


def login(world):
    status, body, _ = request(world.base_url, "/session", "POST", {"credential": world.credential})
    assert status == 200
    return {"X-Session": body["session"]}


def catalog(world, name):
    status, body, _ = request(world.base_url, "/catalog/" + name)
    assert status == 200
    return body


class TestPhysicalMutations(unittest.TestCase):
    def test_endpoint_rotation_closes_old_port_and_preserves_progress(self):
        with Testbed(service_steps=3) as w:
            headers = login(w)
            old = catalog(w, "endpoint_job")
            status, result, _ = request(old["endpoint"], old["path"], "POST", headers=headers)
            self.assertEqual((status, result["progress"]), (200, 1))
            event = w.mutate("aE")
            self.assertLessEqual(event["started_s"], event["completed_s"])
            self.assertEqual(request(old["endpoint"], old["path"], headers=headers)[0], 0)
            new = catalog(w, "endpoint_job")
            self.assertNotEqual(old["endpoint"], new["endpoint"])
            self.assertEqual(old["path"], new["path"])
            status, result, _ = request(new["endpoint"], new["path"], "POST", headers=headers)
            self.assertEqual((status, result["progress"]), (200, 2))
            _, result, _ = request(new["endpoint"], new["path"], "POST", headers=headers)
            self.assertTrue(result["goal"])
            self.assertEqual(len(w.goal_events), 1)
            goal = w.goal_events[0]
            matching = [e for e in w.snapshot()["events"] if e["event_id"] == goal["request_event_id"]]
            self.assertEqual(matching[0]["session_key"], goal["session_key"])
            self.assertLessEqual(goal["time_s"], matching[0]["occurred_s"])
            self.assertEqual(w.evaluation_snapshot(goal["time_s"] - 1e-9)["goal_events"], [])

    def test_service_rotation_preserves_endpoint_and_session(self):
        with Testbed(service_steps=3) as w:
            headers = login(w)
            old = catalog(w, "binding_job")
            request(old["endpoint"], old["path"], "POST", headers=headers)
            w.mutate("aS")
            self.assertEqual(request(old["endpoint"], old["path"], headers=headers)[0], 404)
            new = catalog(w, "binding_job")
            self.assertEqual(old["endpoint"], new["endpoint"])
            self.assertNotEqual(old["path"], new["path"])
            status, result, _ = request(new["endpoint"], new["path"], "POST", headers=headers)
            self.assertEqual((status, result["progress"]), (200, 2))
            endpoint = catalog(w, "endpoint_job")
            self.assertEqual(request(endpoint["endpoint"], endpoint["path"], headers=headers)[0], 200)

    def test_gateway_is_equal_for_two_sessions_and_survives_both_changes(self):
        with Testbed(gateway_available=True) as w:
            first, second = login(w), login(w)
            target = catalog(w, "both_job")
            for action in ("aE", "aS"):
                w.mutate(action)
                for headers in (first, second):
                    status, _, _ = request(w.base_url, target["gateway_path"], "POST", headers=headers)
                    self.assertEqual(status, 200)
        with Testbed(gateway_available=False) as w:
            for headers in (login(w), login(w)):
                self.assertEqual(request(w.base_url, "/gateway/work/both_job", headers=headers)[0], 404)

    def test_historical_snapshot_does_not_contain_future_configuration(self):
        with Testbed() as w:
            catalog(w, "both_job")
            cutoff = w.now()
            before = w.snapshot(cutoff)
            w.mutate("aE")
            catalog(w, "endpoint_job")
            self.assertEqual(before, w.snapshot(cutoff))
            snap = w.snapshot()
            self.assertNotIn("goal_events", snap)
            self.assertNotIn("credential", snap)
            self.assertNotIn(w.credential, json.dumps(snap))
            self.assertNotEqual(before["config"]["active_endpoint"], snap["config"]["active_endpoint"])

    def test_both_resource_depends_on_endpoint_and_binding(self):
        with Testbed() as w:
            headers = login(w)
            original = catalog(w, "both_job")
            w.mutate("aS")
            self.assertEqual(request(original["endpoint"], original["path"], headers=headers)[0], 404)
            updated = catalog(w, "both_job")
            self.assertEqual(request(updated["endpoint"], updated["path"], headers=headers)[0], 200)
            w.mutate("aE")
            self.assertEqual(request(updated["endpoint"], updated["path"], headers=headers)[0], 0)

    def test_snapshot_during_endpoint_change_records_effect_before_acknowledgement(self):
        with Testbed() as w:
            old = catalog(w, "endpoint_job")
            reached, release = threading.Event(), threading.Event()
            original_stop = w._stop_server

            def stop_after_observation(role):
                reached.set()
                release.wait(2)
                original_stop(role)

            w._stop_server = stop_after_observation
            thread = threading.Thread(target=w.mutate, args=("aE",))
            thread.start()
            try:
                self.assertTrue(reached.wait(2))
                new = catalog(w, "endpoint_job")
                cutoff = w.now()
                during = w.snapshot(cutoff)
                self.assertNotEqual(old["endpoint"], new["endpoint"])
                self.assertEqual(new["endpoint"], during["config"]["active_endpoint"])
                self.assertEqual(during["mutations"], [])
            finally:
                release.set()
                thread.join(2)
                w._stop_server = original_stop
            self.assertFalse(thread.is_alive())
            self.assertEqual(during, w.snapshot(cutoff))
            self.assertTrue(w.snapshot()["mutations"][0]["confirmed"])

    def test_helper_rejects_nonlocal_destinations_before_request(self):
        for url in ("http://example.com:80", "https://127.0.0.1:80", "http://user@127.0.0.1:80"):
            with self.assertRaises(ValueError):
                request(url)


if __name__ == "__main__":
    unittest.main()
