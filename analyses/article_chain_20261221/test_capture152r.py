"""Synthetic request groups only. No raw archives or reference phases."""
import unittest
from unittest.mock import patch

import capture152r as c


def event(t, *, target='a', method='GET', status=200):
    return dict(source='http', received_s=t, target=target, method=method,
                path='obj', status=status)


def records(*events):
    return c.direct(dict(events=events, observation_end_s=18))


class Capture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = c.p.models()

    def test_selects_all_direct_at_horizon_without_clients(self):
        rows = records(event(17.99), event(18), event(1, target='peer'),
                       dict(source='auth'), event(2))
        self.assertEqual([x[1] for x in rows], [4, 0])
        self.assertEqual(len(c.replay(rows, (False, False), self.model)), 2)

    def test_same_tick_and_current_response_are_hidden(self):
        seen = []
        call = c.receive

        def capture(*args):
            seen.append(args[3].before)
            return call(*args)

        with patch.object(c, 'receive', capture):
            for status in (200, 401):
                group = records(event(1, status=status), event(1), event(2, status=status))
                masks = c.replay(group, (False, False, False), self.model)
                self.assertEqual(masks[:2], [c.ALL, c.ALL])
        self.assertEqual(seen, ['shared'] * 6)
        first = records(event(1), event(2))
        other = records(event(1), event(2, status=404))
        self.assertEqual(c.replay(first, (False, False), self.model),
                         c.replay(other, (False, False), self.model))

    def test_oracle_preserves_slots_and_original_loss(self):
        rows = records(event(1), event(2), event(3), event(4), event(5))
        links = {0: None, 1: 'x', 2: 'x', 3: 'y', 4: 'y'}
        missing = (False, True, False, False, False)
        res = c.replay(rows, missing, self.model, links)
        self.assertEqual(res[0], 0)
        self.assertEqual(res[1:4], [c.ALL] * 3)
        self.assertEqual(res[3:], c.replay(rows[-2:], missing[-2:], self.model))
        self.assertNotEqual(res[-1], c.ALL)
        self.assertNotIn(0, c.replay(rows, missing, self.model))

    def test_hidden_values_unread_and_empty_shortcut_exact(self):
        rows = records(event(1), event(2, method='POST'), event(3), event(4, target='b'))
        for _, _, e in rows:
            del e['status']
        for links in (None, {0: 'x', 1: None, 2: 'x', 3: 'x'}):
            missing = c.gaps(len(rows), 'empty', 0)
            slow = c.replay(rows, missing, self.model, links, shortcut=False)
            self.assertEqual(slow, c.replay(rows, missing, self.model, links))
            self.assertEqual(slow, [63, 63 if links is None else 0, 63, 63])

    def test_oracle_uses_no_phase_fields(self):
        run = dict(events=[event(1), event(3)],
                   clients=[dict(time_s=2, actor='legit', status=200),
                            dict(time_s=4, actor='agent', status=200)])
        self.assertEqual(c.oracle_links(run), {0:'0', 1:'1'})

    def test_reproducible_original_stream_corruption(self):
        for mode in ('clean', 'single', 'bursts'):
            self.assertEqual(c.gaps(222, mode, 11), tuple(c.p.m.losses(222, mode, 11)))
        with self.assertRaises(ValueError):
            c.replay(records(event(1)), (), self.model)

    def test_recover_masks_and_reject_invalid_alphabet(self):
        cases = {'mixed/clean/0':c.sealed([63, 2]), 'oracle/clean/0':c.sealed([0, 2])}
        data = dict(cases=cases)
        self.assertEqual(c.masks(data, 'mixed', 'clean', 0), [63, 2])
        self.assertEqual(c.masks(data, 'oracle', 'clean', 0), [0, 2])
        for m in (0, 64, True):
            cases['mixed/clean/0'] = c.sealed([m])
            with self.assertRaises(ValueError):
                c.masks(data, 'mixed', 'clean', 0)
        cases['oracle/clean/0']['sha256'] = '0' * 64
        with self.assertRaises(ValueError):
            c.masks(data, 'oracle', 'clean', 0)
