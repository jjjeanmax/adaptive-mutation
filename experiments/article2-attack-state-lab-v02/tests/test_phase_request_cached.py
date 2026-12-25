"""Separation of histories, collision cases, rotation and eviction."""
from random import Random
import unittest

from phase_request_cached import CachedReceiver
from phase_request_recurrence import ALL, Receiver
from phase_request_series import Link
from test_phase_request_recurrence import fitted, item, put


class TestCachedReceiver(unittest.TestCase):
    def test_exact_reuse_without_sharing_repeat_flag(self):
        obs = CachedReceiver(*fitted())
        for i in range(20):
            k = str(i)
            put(obs, i, item(i, key=k))
        self.assertEqual(obs.cache_info().hits, 19)
        with self.assertRaises(TypeError):
            obs.ready['1'].other[None] = ()
        self.assertEqual(put(obs, 21, item(21, 2, key='1')), (2,))
        self.assertEqual(put(obs, 22, item(22, 2, key='2')), (2,))
        self.assertEqual(put(obs, 23, item(23, 2, key='2')), (1,))
        self.assertEqual(put(obs, 24, item(24, 2, key='3')), (2,))
        self.assertEqual(CachedReceiver(*fitted()).cache_info().currsize, 0)

    def test_multiple_rotations_and_stop(self):
        obs = CachedReceiver(*fitted())
        a, b = item(0), item(1, 2, key='b')
        self.assertEqual(obs.begin(0, (a, b), complete=True), (ALL, ALL))
        self.assertTrue(obs.finish((Link('1','c'), Link('0','b'))))
        self.assertEqual(set(obs.ready), {'c'})
        self.assertEqual(put(obs, 1, item(2, 2, key='c')), (1,))
        self.assertEqual(obs.begin(2, (item(3, key='b'),), complete=True), (ALL,))
        self.assertFalse(obs.valid or obs.cache_info().currsize or obs.ready)

    def test_invalid_link_clears_state(self):
        obs = CachedReceiver(*fitted())
        put(obs, 0, item(0))
        obs.begin(1, (item(1),), complete=True)
        self.assertFalse(obs.finish((Link('0','a'),)))
        self.assertFalse(obs.paths or obs.objects or obs.cache_info().currsize)

    def test_no_guess_between_tied_orders(self):
        obs = CachedReceiver(*fitted())
        put(obs, 0, item(0), item(1, 2))
        self.assertIsNone(obs.ready['a'])
        self.assertEqual(len(obs.paths['a']), 2)
        self.assertEqual(obs.cache_info().currsize, 0)

    def test_same_outputs_after_eviction(self):
        model = fitted()
        obs, machine = CachedReceiver(*model), Receiver(*model)
        rng = Random(162)
        for t in range(530):
            call = item(t, rng.randrange(3), rng.randrange(8), rng.choice(('GET','POST')), str(t%8))
            self.assertEqual(put(obs, t, call), put(machine, t, call))
        self.assertEqual(obs.cache_info().currsize, 256)
        self.assertGreater(obs.cache_info().misses, 256)
        self.assertEqual(obs.paths, machine.paths)
