"""No external archives. Exercise the causal input and separate retrospective audit."""
import unittest
from dataclasses import replace
from transfer97 import (link, jointly_identified, partition, reference, prefix,
                        Example, Side, evaluate, split, SERIES)
from history97 import signature, Support, SuffixSupport, STAGES, ROLES


def event(t, key='a'):
    return dict(method='GET', status=200, bytes=186, path='/one', session_key=key,
                request_started_s=t, received_s=t+.002, occurred_s=t+.001, source='http')


def audit(t):
    return dict(agent_session_key='a', legit_session_key='b',
                agent_requests=[dict(event(.1), started_s=.1, completed_s=t, slot=0)],
                legit_requests=[dict(event(.1), started_s=.1, completed_s=.6, slot=0)],
                agent_stages=[dict(time_s=.1, stage='discover'), dict(time_s=.4, stage='collect')])


A, B = signature('GET', 200, 186), signature('POST', 200, 123)


class Audit(unittest.TestCase):
    def test_repeated_operation_no_key_in_join(self):
        a, b = event(.2), event(.35, 'b')
        self.assertEqual('multiple', link(a, audit(.3))[0])
        self.assertFalse(jointly_identified([a, b], audit(.5)))
        self.assertTrue(jointly_identified([b, a], audit(.3)))
        with self.assertRaises(ValueError):
            jointly_identified([dict(a, session_key='b'), b], audit(.3))

    def test_no_fake_chronology(self):
        self.assertEqual('missing', link(event(.7), audit(.2))[0])
        self.assertEqual('conflict', link(event(.3), audit(.2))[0])
        self.assertEqual('discover', reference(audit(.3), 'a', .4))
        self.assertEqual('routine', reference(audit(.3), 'b', .4))
        self.assertEqual('before', reference(audit(.3), 'a', .1))

    def test_opening_is_not_a_label(self):
        a = dict(event(.01, None), method='POST', path='/session')
        b = event(.1)
        inp = dict(events=[a, b], mutations=[], end_s=.2)
        self.assertEqual({'a': [b]}, partition(inp))
        self.assertEqual((), prefix([b], b['received_s']))
        for change in (dict(end_s=b['received_s']), dict(mutations=[1]),
                       dict(events=[event(.1, None)])):
            with self.assertRaises(ValueError):
                partition(dict(inp, **change))

    def test_symbols(self):
        self.assertEqual(A, signature('GET', 200, 128))
        self.assertNotEqual(A, signature('GET', 200, 127))
        for size in (-1, 2.5, True):
            with self.assertRaises(ValueError):
                signature('GET', 200, size)

    def test_support(self):
        model = Support([((A,), 'routine'), ((A,), 'discover'), ((A, B), 'collect')])
        self.assertEqual((ROLES, {'routine','discover'}, True), model.predict((A,)))
        self.assertEqual((ROLES, STAGES, False), model.predict((B,)))
        self.assertEqual(({'participant'}, {'collect'}, True), model.predict((A,B)))

    def test_unknown_suffix(self):
        model = SuffixSupport([((A,), 'routine'), ((A, B), 'collect'), ((B, A), 'discover')])
        self.assertEqual((ROLES, {'routine','discover'}, True), model.predict((A,)))
        self.assertEqual(({'participant'}, {'collect'}, False), model.predict((B,A,B)))
        self.assertEqual((ROLES, STAGES, False), model.predict(()))

    def test_train_isolation(self):
        a = Example(SERIES[0][1], 'C1', 19, 7, 'first', (), False, False, 1, False)
        b = replace(a, block=20, seed=10, case='C2')
        self.assertEqual(([a], [b]), split([a,b], without='C2'))
        with self.assertRaises(ValueError):
            split([a, replace(b, seed=7)])

    def test_same_input_keeps_pair_ambiguous(self):
        x = Side((A,), 'routine', 6, 0)
        pair = Example('s','C1',25,1,'first',(x, replace(x,stage='discover')),False,True,1,True)
        d = evaluate([pair], {'prefix': Support([((A,), 'routine'), ((A,), 'discover')])})
        self.assertEqual(0, d['both_correct']['prefix'])
        self.assertEqual(2, d['status']['prefix']['uncertain'])
        self.assertEqual(1, d['status']['forced']['wrong'])
        self.assertEqual(0, d['status']['prefix']['excluded'])
