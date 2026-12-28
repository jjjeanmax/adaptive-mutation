"""Passive diagnostic 284, including the negative common-error control."""
import unittest
from unittest.mock import patch

import diagnostic284 as d
from phase_request_arrival import Call, Result, Seen
from phase_request_outcome_history import Note


class TestDiagnostic284(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.setup = d.base.f.model()

    def prepare(self, *, status=401, verb='POST', witness=False,
                checked=True, rotated=False, joined=False, site=0):
        obs = d.Probe(*self.setup)
        prev = Call('first', 'x', verb, site, 3 if verb == 'POST' else 2)
        q = prev._replace(token='previous')
        for at, call in ((0, prev), (10, q)):
            self.assertEqual(obs.chain(at, call).grouped, 63)
            result = Result(call.token, 'y' if rotated and at else 'x', status, joined)
            obs.close(result, witness, access_source=checked)
        return obs, q._replace(token='current')

    @staticmethod
    def row(status=401):
        return dict(receipts=(Seen('previous', 'x', 11),),
                    notes=(Note('previous', 'x', 'x', 11, 12, False),),
                    codes=(d.Code('previous', 'x', 'x', 11, 12, status),))

    def test_only_one_lookup_and_does_not_confirm_first_registration(self):
        obs, q = self.prepare()
        self.assertEqual(obs.chain(13, q, **self.row()).grouped, 4)
        self.assertEqual(obs.reason, ('POST', 401, 3, 3))
        self.assertFalse(obs.tracker.live['x'][3])
        obs.close(Result(q.token, 'x', 401, False), False, access_source=True)
        self.assertEqual(obs.chain(14, q._replace(token='last')).grouped, 63)
        self.assertIsNone(obs.reason)

    def test_not_just_any_negative_code(self):
        for status in (409, 404, 401.0, False, None):
            with self.subTest(status=status):
                obs, q = self.prepare()
                self.assertEqual(obs.chain(13, q, **self.row(status)).grouped, 63)
                self.assertIsNone(obs.reason)

    def test_timing_and_link_integrity(self):
        for field, value in (('received', 13), ('returned', 9), ('before', 'other'),
                             ('after', 'other'), ('token', 'other'), ('received', 12.0)):
            with self.subTest(field=field):
                obs, q = self.prepare()
                data = self.row()
                data['codes'] = (data['codes'][0]._replace(**{field: value}),)
                self.assertEqual(obs.chain(13, q, **data).grouped, 63)
                self.assertIsNone(obs.reason)

    def test_window_on_previous_call_not_next_client_report(self):
        for gap in (d.GAP, d.GAP + 1):
            obs, q = self.prepare()
            obs.chain(10 + gap, q, **self.row())
            self.assertEqual(obs.reason is not None, gap == d.GAP)

    def test_invalid_or_duplicate_projection_cannot_help(self):
        for name in ('receipts', 'notes', 'codes'):
            for copies in (0, 2):
                obs, q = self.prepare()
                data = self.row()
                data[name] *= copies
                self.assertEqual(obs.chain(13, q, **data).grouped, 63)
                self.assertIsNone(obs.reason)
        obs, q = self.prepare()
        with self.assertRaises(ValueError):
            obs.chain(13, q, codes=(object(),))

    def test_duplicate_on_other_line_revokes_link(self):
        obs, q = self.prepare()
        for k in (13, 14):
            other = Call(str(k), 'z', 'GET', 1, 1)
            obs.chain(k, other, **self.row())
            obs.close(Result(other.token, 'z', 200, False))
        self.assertEqual(obs.chain(15, q).grouped, 63)
        self.assertIsNone(obs.reason)

    def test_unsupported_source_or_changed_context(self):
        for opts in (dict(checked=False), dict(witness=None), dict(status=None),
                     dict(status=409), dict(rotated=True)):
            with self.subTest(opts=opts):
                obs, q = self.prepare(**opts)
                obs.chain(13, q._replace(before='y' if opts.get('rotated') else 'x'),
                          **self.row())
                self.assertIsNone(obs.reason)
        for opts in (dict(service=1), dict(kind=0), dict(kind=4),
                     dict(method='GET', kind=2)):
            obs, q = self.prepare()
            obs.chain(13, q._replace(**opts), **self.row())
            self.assertIsNone(obs.reason)

    def test_read_requires_matched_status_and_no_auth_bit(self):
        for status in (401, 404):
            obs, q = self.prepare(verb='GET', status=status, witness=None, checked=False)
            obs.chain(13, q, **self.row(status))
            self.assertEqual(obs.reason, ('GET', status, 2, 2))

    def test_no_current_or_equal_time_status_read(self):
        class Guarded(dict):
            def __getitem__(self, k):
                if k in ('status', 'bytes'):
                    raise AssertionError('read before prediction')
                return super().__getitem__(k)

        def fake(rec, i, case):
            yield 100, Call('call', 'key', 'GET', 0, 2), (), None, None
            raise AssertionError('consumed current result')

        kept = [Guarded(time_s=t, actual_response_binding={}) for t in (1e-7, 2e-7)]
        with patch.object(d.base.b, 'prepare', return_value=(kept, 0, 'clean', None)), \
                patch.object(d.base.f.t.old, 'inputs', side_effect=fake):
            stream = d.archive(dict(events=[Guarded()], mutations=[]), 0, 'clean')
            self.assertEqual(next(stream)[-2:], ((), ()))
            for token in ('call', 'future'):
                kept[0] = Guarded(time_s=0, actual_response_binding={'request_id': token})
                with self.assertRaises(ValueError):
                    next(d.archive(dict(events=[Guarded()], mutations=[]), 0, 'clean'))

    def test_client_code_error_changes_only_after_a_finished_exchange(self):
        events = [['POST', 0, 3, 409, False]] * 3 + [['POST', 0, 3, 200, False]]
        a, b = [list(d.observe(self.setup, d.routine(events, 25, shared=shared)))
                for shared in (True, False)]
        self.assertEqual(a[:2], b[:2])
        self.assertEqual((a[2][0], b[2][0]), (4, 63))

    def test_public_regression(self):
        rows = d.controls()
        self.assertEqual(rows['shared']['POST']['new_exclusions'], 720)
        self.assertEqual(rows['shared']['GET']['changed'], 0)
        self.assertEqual(rows['original_code']['POST']['changed'], 0)
        self.assertEqual(rows['original_code']['GET']['changed'], 0)


if __name__ == '__main__':
    unittest.main()
