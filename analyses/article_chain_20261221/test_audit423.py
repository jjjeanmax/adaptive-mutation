import copy
import unittest

from audit423 import audit


_PATH = {'O': '/session', 'H': '/handoff', 'J': '/relay', 'C': '/items/1', 'R': '/relay/1'}
_EFFECT = {'O': 'session', 'H': 'ticket', 'J': 'session', 'C': 'items'}


def _both(code=None, wide=None, version=None):
    return ((code, wide, version),) * 2


def _job(batches, step=44_000_000, *, active=True):
    job = dict(calls=[], proofs=[], effects=[], pauses=[], gate=[], extra=[])
    for i, batch in enumerate(batches):
        begin = 10_000 + i*step
        for j, symbol in enumerate(batch):
            op = symbol if symbol in _PATH else 'O'
            code = {'!': 401, '?': 409, 'x': 0}.get(symbol, 200)
            route = ('A', 'GET' if op in 'CR' else 'POST', _PATH[op])
            t = begin + 100*j
            job['calls'].append((str(t), route, t, t+1, t+2, code, ()))
            job['proofs'].append((None, None, code != 0))
            job['effects'].append(_EFFECT.get(op, '-') if code == 200 else '-')
        rank = len(job['calls'])
        enter = begin + 5_000
        job['pauses'].append((rank, enter-1, (), enter))
        job['gate'].append([enter, (), False, enter+1, enter+1000])
        job['extra'].append([rank, enter+2, _both() if active else ()])
    return job


class TestAudit(unittest.TestCase):
    def check(self, job, d=0):
        before = copy.deepcopy(job)
        self.assertEqual(audit({'jobs': ([job], [])}, d, True), len(job['gate']))
        self.assertEqual(before, job)

    def reject(self, job):
        with self.assertRaises(ValueError):
            audit({'jobs': ([job], [])}, 0, True)

    def test_exact_threshold_once_and_delayed_wide_signal(self):
        job = _job([''] + ['C']*16)
        job['extra'][5][2] = _both(16, None, 16)
        job['extra'][15][2] = _both(None, 16, None)
        self.check(job)
        job['extra'][6][2] = _both(16, None, 16)
        self.reject(job)

    def test_missing_one_nanosecond_and_no_first_pause(self):
        job = _job([''] + ['HJ']*6)
        job['gate'][4][-1] -= 1
        job['extra'][6][2] = _both(32, None, 32)
        self.check(job)
        job['extra'][5][2] = _both(32, None, 32)
        self.reject(job)
        self.check(_job(['HJ']*7, step=200_000_000))

    def test_reset_after_incomplete_or_extra_call_and_reversed_order(self):
        for interruption in ('H', 'HJH', 'JH', 'R', ''):
            job = _job([''] + ['HJ']*5 + [interruption] + ['HJ']*5, step=154_000_000)
            job['extra'][5][2] = job['extra'][11][2] = _both(32, 32, 32)
            job['extra'][11][2] = ((32, 32, 32), (None, 32, 32))
            self.check(job, 1)

    def test_open_alternatives_and_group_boundaries(self):
        job = _job(['!', 'O', '?', 'O', 'x', 'O', 'C!', 'O', '!', 'OC'])
        job['extra'][1][2] = _both(8, 8, 8)
        job['extra'][3][2] = _both(None, 8, 8)
        self.check(job)
        job['extra'][5][2] = _both(None, 8, 8)
        self.reject(job)

    def test_loss_counts_even_unpaused_calls_but_not_other_lane(self):
        prior = _job(['R']*19)
        for key in ('pauses', 'gate', 'extra'):
            prior[key].pop()
        current = _job(['!', 'O'])
        current['extra'][1][2] = ((8, 8, 8), (None, 8, 8))
        neighbour = _job(['!', 'O'])
        neighbour['extra'][1][2] = _both(8, 8, 8)
        row = dict(jobs=([prior, current], [neighbour]))
        self.assertEqual(audit(row, 0, True), 22)
        prior['effects'][-1] = 'session'
        with self.assertRaises(ValueError):
            audit(row, 0, True)

    def test_lost_status_breaks_only_status_suffix(self):
        prior = _job(['R']*18)
        current = _job([''] + ['C']*10)
        current['extra'][5][2] = ((16, None, 16), (None, None, 16))
        current['extra'][10][2] = ((None, None, None), (16, None, None))
        self.assertEqual(audit(dict(jobs=([prior, current], [])), 0, True), 29)

    def test_control_and_empty_tasks(self):
        job = _job(['!', 'O'], active=False)
        row = dict(jobs=([job], [_job([])]))
        self.assertEqual(audit(row, 1, False), 2)
        job['extra'][0][2] = _both()
        with self.assertRaises(ValueError):
            audit(row, 1, False)

    def test_reject_tampering(self):
        for field in ('rank', 'time', 'effect', 'status', 'proof', 'missing', 'type'):
            job = _job(['!', 'O'])
            job['extra'][1][2] = _both(8, 8, 8)
            if field == 'rank':
                job['extra'][0][0] = 2
            elif field == 'time':
                job['extra'][0][1] = job['gate'][0][-1] + 1
            elif field == 'effect':
                job['effects'][1] = '-'
            elif field == 'status':
                job['effects'][0] = 'session'
            elif field == 'proof':
                job['proofs'][0] = (None, None, 1)
            elif field == 'missing':
                job['extra'].pop()
            else:
                job['extra'][1][2] = _both(8.0, 8, 8)
            self.reject(job)


if __name__ == '__main__':
    unittest.main()
