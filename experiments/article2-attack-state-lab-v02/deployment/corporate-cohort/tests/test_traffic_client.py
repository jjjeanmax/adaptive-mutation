"""Bounded client fixtures, not real traffic or estimator quality measurements."""
import importlib.util
import json
from pathlib import Path
import unittest

_spec = importlib.util.spec_from_file_location('cohort_traffic_fixture', Path(__file__).parents[1]/'traffic_client.py')
client = importlib.util.module_from_spec(_spec);_spec.loader.exec_module(client)


class Response:
    def __init__(self, status):self.status_code, self.closed = status, False
    def close(self):self.closed = True


class Session:
    def __init__(self):self.calls, self.responses, self.closed, self.authenticated = [], [], False, False
    def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        body = kwargs.get('json')
        if url.endswith('/api/login'):
            success = body['password'] == 'private-fixture-secret'
            self.authenticated = self.authenticated or success
            status = 200 if success else 401
        elif url.endswith('/api/items') or url.endswith('/api/session'):status = 200
        else:status = 404
        response = Response(status);self.responses.append(response);return response
    def close(self):self.closed = True


class TrafficClientTests(unittest.TestCase):
    def test_probe_keeps_one_authenticated_session_across_actual_acquisition_barrier(self):
        session = Session();barriers = []
        def acquire(rows):
            self.assertTrue(session.authenticated)
            self.assertEqual(len(session.calls), 3)
            self.assertEqual([row['status'] for row in rows], [200, 200, 200])
            barriers.append(rows)
        result = client.run('qa_tr', 'credential_probe', 'private-fixture-secret',
                            session_factory=lambda:session, barrier=acquire)
        self.assertEqual(len(barriers), 1)
        self.assertEqual([row['status'] for row in result['observations']], [200]*3+[401]*8)
        self.assertTrue(session.authenticated)
        self.assertTrue(session.closed)
        self.assertTrue(all(response.closed for response in session.responses))
        self.assertNotIn('private-fixture-secret', json.dumps(result))
        for method, url, values in session.calls:
            self.assertTrue(url.startswith(client.TARGET+'/'))
            self.assertFalse(values['allow_redirects'])
            if values['json'] is not None:self.assertEqual(set(values['json']), {'username', 'password'})
        self.assertFalse(session.trust_env)
        self.assertEqual(session.verify, str(client.CA))

    def test_barrier_failure_refuses_all_probe_requests_without_leaking_error(self):
        session = Session()
        def refuse(_):raise ValueError('secret-cookie-private-fixture-secret')
        result = client.run('qa_va', 'route_probe', 'private-fixture-secret', session_factory=lambda:session, barrier=refuse)
        self.assertEqual(result['status'], 'bounded_https_sequence_failed')
        self.assertEqual(len(session.calls), 3)
        self.assertNotIn('secret', json.dumps(result))
        self.assertTrue(session.closed)

    def test_retry_is_one_own_account_failure_then_success_without_probe_barrier(self):
        session = Session()
        def wrong_barrier(_):raise AssertionError('normal traffic cannot enter a probe phase')
        result = client.run('emp_te', 'normal_retry', 'private-fixture-secret', session_factory=lambda:session, barrier=wrong_barrier)
        self.assertEqual([row['status'] for row in result['observations']], [200, 401, 200, 200])
        self.assertEqual(result['status'], 'bounded_https_sequence_completed')
        self.assertTrue(all(values['json']['username']=='emp_te' for _, _, values in session.calls if values['json']))

    def test_unknown_target_mode_or_principal_cannot_create_a_session(self):
        for principal, action in [('alice','normal'), ('qa_tr','shell'), ('qa_tr','https://example.org')]:
            with self.subTest(principal=principal, action=action), self.assertRaises(ValueError):
                client.run(principal, action, 'private-fixture-secret', session_factory=lambda:self.fail('network session opened'))


if __name__ == '__main__':unittest.main()
