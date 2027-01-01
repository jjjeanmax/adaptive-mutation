import unittest
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

from phase_connection440 import Registry


CLIENT = ('127.0.0.1', 50321)
OTHER = ('127.0.0.1', 50322)
SERVER = ('127.0.0.1', 8001)
ROUTE = ('GET', 'C')
PAYLOAD = (0, 4, -10, 123456789)


class ConnectionTests(unittest.TestCase):
    def setUp(self):
        self.registry = Registry()

    def test_exact_direction_and_one_use(self):
        r = self.registry
        self.assertTrue(r.empty())
        self.assertIsNone(r.receive(SERVER, CLIENT, ROUTE))
        ticket = r.post(CLIENT, SERVER, ROUTE, PAYLOAD)
        self.assertGreater(ticket, 0)
        self.assertIsNone(r.receive(CLIENT, SERVER, ROUTE))
        self.assertIsNone(r.receive(SERVER, OTHER, ROUTE))
        self.assertIsNone(r.receive(OTHER, CLIENT, ROUTE))
        self.assertEqual(r.receive(SERVER, CLIENT, ROUTE), (ticket, PAYLOAD))
        self.assertIsNone(r.receive(SERVER, CLIENT, ROUTE))
        self.assertFalse(r.empty())
        self.assertTrue(r.finish(ticket))
        self.assertFalse(r.finish(ticket))
        self.assertTrue(r.empty())

    def test_conflict_does_not_replace_owner_or_revive_consumed_publication(self):
        r = self.registry
        ticket = r.post(CLIENT, SERVER, ROUTE, ())
        for accepted in (False, True):
            for a, b in ((CLIENT, SERVER), (SERVER, CLIENT)):
                with self.assertRaises(ValueError):
                    r.post(a, b, ('POST', 'O'), (1,))
            expected = None if accepted else (ticket, ())
            self.assertEqual(r.receive(SERVER, CLIENT, ROUTE), expected)
        self.assertTrue(r.finish(ticket))
        self.assertTrue(r.empty())

    def test_route_mismatch_consumes_and_fails_closed(self):
        r = self.registry
        for wrong in (('POST', 'C'), ('GET', 'D'), None, ['GET', 'C']):
            ticket = r.post(CLIENT, SERVER, ROUTE, PAYLOAD)
            self.assertIsNone(r.receive(SERVER, CLIENT, wrong))
            self.assertIsNone(r.receive(SERVER, CLIENT, ROUTE))
            self.assertFalse(r.finish(ticket))
            self.assertTrue(r.empty())

    def test_cancel_reuse_and_stale_or_foreign_generation(self):
        r, other = self.registry, Registry()
        old = r.post(CLIENT, SERVER, ROUTE, PAYLOAD)
        self.assertFalse(r.finish(old))
        self.assertIsNone(r.receive(SERVER, CLIENT, ROUTE))
        current = r.post(CLIENT, SERVER, ROUTE, (3,))
        foreign = other.post(CLIENT, SERVER, ROUTE, PAYLOAD)
        self.assertEqual(len({old, current, foreign}), 3)
        for bad in (old, foreign, True, float(current), [current]):
            self.assertFalse(r.finish(bad))
        self.assertEqual(r.receive(SERVER, CLIENT, ROUTE), (current, (3,)))
        self.assertFalse(r.finish(old))
        self.assertFalse(r.finish(foreign))
        self.assertTrue(r.finish(current))
        self.assertFalse(other.finish(foreign))
        self.assertTrue(r.empty())
        self.assertTrue(other.empty())

    def test_same_server_parallel_clients(self):
        r = self.registry
        a = r.post(CLIENT, SERVER, ROUTE, (1,))
        b = r.post(OTHER, SERVER, ROUTE, (2,))
        self.assertEqual(r.receive(SERVER, OTHER, ROUTE), (b, (2,)))
        self.assertTrue(r.finish(b))
        self.assertEqual(r.receive(SERVER, CLIENT, ROUTE), (a, (1,)))
        self.assertTrue(r.finish(a))
        self.assertTrue(r.empty())

    def test_bad_inputs_are_not_published(self):
        r = self.registry
        for bad in (None, SERVER, ('127.0.0.2', 10), ['127.0.0.1', 10],
                    ('127.0.0.1', 0), ('127.0.0.1', 65536), ('127.0.0.1', True)):
            with self.assertRaises(ValueError):
                r.post(bad, SERVER, ROUTE, PAYLOAD)
            self.assertIsNone(r.receive(SERVER, bad, ROUTE))
        for bad in (('GET', ''), ('C',), (1, 2), ['GET', 'C']):
            with self.assertRaises(ValueError):
                r.post(CLIENT, SERVER, bad, PAYLOAD)
        for bad in ([2], (1, []), (1, True), (2.0,)):
            with self.assertRaises(ValueError):
                r.post(CLIENT, SERVER, ROUTE, bad)
        self.assertTrue(r.empty())

    def test_simultaneous_receives_have_one_winner(self):
        r = self.registry
        ticket = r.post(CLIENT, SERVER, ROUTE, PAYLOAD)
        barrier = Barrier(8, timeout=5)

        def claim(_):
            barrier.wait()
            return r.receive(SERVER, CLIENT, ROUTE)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(claim, range(8)))
        self.assertCountEqual(results, [(ticket, PAYLOAD)] + [None] * 7)
        self.assertTrue(r.finish(ticket))
        self.assertTrue(r.empty())
