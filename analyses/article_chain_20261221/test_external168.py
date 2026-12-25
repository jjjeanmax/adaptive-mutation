"""Synthetic audit records only, no network access."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import external168 as e


def stamp(k):
    return f'2023-01-02T00:00:{k:02}'


def create(k, subject, v='create_user'):
    return stamp(k), e.PROVISION, 'service', 's', v, subject


def enter(k, subject, sid, v='log_in', dst=''):
    return stamp(k), 'login_portal', subject, sid, v, dst


class TestIAM(unittest.TestCase):
    def test_role_granted_at_creation_and_previously_known_at_login(self):
        rows = [enter(7, 'a', 's1'), create(3, 'a', 'assign_role'), create(3, 'a')]
        r = e.audit(rows)
        self.assertEqual(r['reverse_steps'], 1)
        p = r['provision']
        self.assertEqual(p['first_assignment_same_second'], 1)
        self.assertEqual(p['all_grants_before_login'], 1)
        self.assertEqual(p['distinct_login_session'], 1)
        self.assertEqual(p['first_assignment_strictly_later'], 0)

    def test_repeated_target_and_ties(self):
        r = e.audit([create(2, 'a'), create(3, 'a'), create(4, 'b'),
                     enter(6, 'b', 'a1'), enter(6, 'b', 'a2'), create(6, 'c'),
                     enter(6, 'c', 'a3')])
        self.assertEqual(r['provision']['ambiguous_or_no_session'], 2)
        self.assertEqual(r['provision']['first_login_tie'], 1)
        self.assertEqual(r['provision']['first_login_not_later'], 1)
        self.assertFalse(r['awaiting'])

    def test_admin_close_does_not_close_own_session(self):
        r = e.audit([enter(1, 'a', 'p'), enter(2, 'a', 'p', 'close_session', 'b'),
                     enter(3, 'a', 'q'), enter(5, 'a', 'q', 'log_out'),
                     enter(5, 'a', 'r'), enter(6, 'a', 'r', 'close_session')])
        s = r['session_intervals']
        self.assertEqual(s['positive_span'], 2)
        self.assertEqual(s['no_self_closure'], 1)
        self.assertEqual(s['same_actor_touching_pairs'], 1)
        self.assertEqual(s['sessions_in_overlap'], 0)

    def test_session_overlap_only_for_same_actor(self):
        r = e.audit([enter(1, 'a', 'p'), enter(2, 'a', 'q'), enter(2, 'b', 'r'),
                     enter(4, 'a', 'q', 'log_out'), enter(5, 'a', 'p', 'log_out'),
                     enter(4, 'b', 'r', 'log_out')])
        s = r['session_intervals']
        self.assertEqual(s['same_actor_overlapping_pairs'], 1)
        self.assertEqual(s['sessions_in_overlap'], 2)

    def test_pending_overlap_and_reversal(self):
        r = e.audit([create(1, 'a'), create(2, 'b'), create(4, 'c'),
                     enter(4, 'b', 'q'), enter(7, 'a', 'p'), enter(9, 'c', 'r')])
        self.assertEqual(r['awaiting'], dict(opened_with_others=2, overlap_pairs=2,
                         peak_pending=2, adjacent_end_reversal=1))

    def test_invalid_archive(self):
        with TemporaryDirectory() as root:
            p = Path(root) / 'data.csv'
            p.write_bytes(b'wrong input')
            with self.assertRaises(ValueError):
                list(e.records(p))

    def test_strict_precedence_and_no_future_filter(self):
        r = e.audit([create(1, 'a'), create(2, 'b'), enter(3, 'a', 'q'), create(3, 'c')])
        self.assertEqual(r['before_login'], dict(compared=1, single_pending=0,
                         maximum_pending=2, last_pending_correct=0))
        with self.assertRaises(ValueError):
            e.audit([create(1, 'a'), create(1, 'b')])

    def test_simultaneous_first_logins_see_same_pending_set(self):
        r = e.audit([create(1, 'a'), create(2, 'b'), enter(3, 'a', 'q'), enter(3, 'b', 'p')])
        self.assertEqual(r['before_login'], dict(compared=2, single_pending=0,
                         maximum_pending=2, last_pending_correct=1))
