from itertools import product
import unittest

from .task_enrollment import links, Link, PHASES

SCOPE = ['node', 'session', 'epoch', 'resource', 'clock']


def sample(bad='', handoff=False):
    data = []
    for i, t in enumerate('xy'):
        inst = 'ab'[i]
        for s in 'DRK':
            data.append(dict(source=s, scope=SCOPE, key=t if s=='D' else inst,
                             at=2, task='uv'[i ^ int(s in bad)]))
        for step, at in [('read', 3), ('use', 5)]:
            j = i ^ int(step == 'use' and handoff)
            data.append(dict(source='wire', scope=SCOPE, tx=t, step=step,
                             at=at, instance='ab'[j]))
    return data


def apply(data, tick=6, **kw):
    return links(SCOPE, 'xy', 'uv', data, tick, 10, **kw)


class TestEnroll(unittest.TestCase):
    def test_symmetric_conflict_and_shared_fault(self):
        for bits in product((False,True), repeat=3):
            bad = ''.join(s for s, bit in zip('DRK', bits) if bit)
            r = apply(reversed(sample(bad)))
            self.assertEqual(r['x'].task, {'':'u','DRK':'v'}.get(bad))
            self.assertEqual(r['y'].task, {'':'v','DRK':'u'}.get(bad))
            self.assertEqual(apply(sample(bad,True))['x'].status,'different_sender')

    def test_cuts(self):
        logs = sample()
        self.assertEqual(apply(logs, 5)['x'].status, 'incomplete')
        self.assertEqual(apply(logs, 12)['x'].status,'expired_enrollment')
        self.assertEqual(apply(logs+[dict(at=6)]),apply(logs))
        self.assertEqual(apply(logs+[dict(at=6)],7)['y'].status,'foreign_enrollment')
        self.assertEqual(apply(logs[1:])['x'].status,'incomplete_enrollment')
        self.assertIsNone(apply(logs+[logs[0]])['y'].task)
        self.assertIsNone(apply(logs+[logs[3]])['x'].task)
        self.assertIsNone(apply(logs+[dict(logs[2], scope=SCOPE[::-1])])['x'].task)
        logs[2]['at'] = 3
        self.assertEqual(apply(logs)['x'].status,'registration_after_start')

    def test_one_contradiction_can_veto_every_phase(self):
        for q in PHASES:
            good = apply(sample())['x']
            self.assertEqual(good.restrict('u', [q], 6), [q])
            self.assertEqual(good.restrict('v', [q], 6), list(PHASES))
            self.assertEqual(good.restrict('u', [q], 12), list(PHASES))
            self.assertEqual(apply(sample('K'))['x'].restrict('u', [q], 6), list(PHASES))

    def test_no_reusable_or_duplicate_task(self):
        logs = sample()
        logs[2]['task'] = 'v'
        self.assertEqual(apply(logs)['x'].status, 'conflicting_enrollment')
        self.assertEqual(apply(logs,sources='R')['x'].task, 'u')
        with self.assertRaises(ValueError):
            links(SCOPE,'xx','uv',sample(),6,10)
        with self.assertRaises(ValueError):
            apply(sample(),tick=True)
