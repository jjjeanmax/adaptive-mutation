"""Causal replays using only invented task records from the 186 protocol tests."""
import unittest
from io import BytesIO

import observe194 as observer
from test_review186 import read, rows, sample, r
from predict194 import predict, corrupt


def example():
    plan, data = sample()
    raw = read(data['stream'])
    raw[6]['calls'][0]['repeated'] = False
    return raw


class StreamTest(unittest.TestCase):
    def test_bad_bit_does_not_destroy_following_forecasts(self):
        raw = example()
        base, _, retired = predict(raw, 'old_first')
        good, _, _ = predict(raw, 'refresh')
        noisy, _, bad = predict(raw, 'refresh_first')
        self.assertTrue(retired)
        self.assertFalse(base[-1]['bound'])
        self.assertFalse(bad)
        self.assertTrue(noisy[-1]['bound'])
        # This fixture has two task scopes, different from the replay harness.
        self.assertEqual(noisy, good)

    def test_no_use_of_future_labels_or_confirmation(self):
        raw = example()
        sink = BytesIO()
        def feed():
            for i, line in enumerate(corrupt(raw, 'refresh_every')):
                if i % 2:
                    self.assertEqual(len(read(sink.getvalue())), i//2+1)
                yield line
        observer.run(feed(), r.Output(sink), 1)
        out = read(sink.getvalue())
        raw[7]['resources'][0]['resource'] = 122
        self.assertEqual(predict(raw, 'refresh_every')[0][:4], out[:4])

    def test_receipt_must_be_scoped_and_on_time(self):
        for key, value in (('task', 'other'), ('service', 90), ('phase', 3),
                           ('received', 402), ('received', 408), ('resource', True),
                           ('before', 'other'), ('after', 'other'), ('version', True)):
            raw = example()
            raw[7]['resources'][0][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                observer.run(BytesIO(rows(raw)), r.Output(BytesIO()), 1)

    def test_missing_receipt_retires_only_the_affected_scope(self):
        raw = example()
        raw[7]['resources'] = []
        last = raw[8]
        call = dict(last['calls'][0], task='r', request='parallel')
        last['calls'].append(call)
        last['assignments'].append(dict(call, received=490, expires=529))
        raw[9]['links'].append(dict(request='parallel', after='key'))
        result, _, _ = predict(raw, 'refresh_every')
        self.assertEqual((result[-2]['mask'], result[-2]['bound']), (63, False))
        self.assertTrue(result[-1]['bound'])

    def test_absent_method_and_service_are_outside_profile(self):
        raw = example()
        for kind in ('assignments', 'calls'):
            for key in ('method', 'service'):
                del raw[6][kind][0][key]
        del raw[6]['calls'][0]['repeated']
        raw[7]['resources'] = []
        out, _, retired = predict(raw, 'refresh')
        self.assertTrue(retired)
        self.assertEqual([(x['mask'], x['bound']) for x in out[-2:]], [(63, False)]*2)

    def test_bad_type_is_not_a_supported_fault(self):
        for value in (1, 0, 'true', [], None):
            raw = example()
            raw[6]['calls'][0]['repeated'] = value
            with self.assertRaises(ValueError):
                predict(raw, 'refresh')

    def test_mismatch_and_absence_are_different(self):
        raw = example()
        state = observer.Tasks(1)
        observer.old.run(corrupt(raw, 'refresh_first'), r.Output(BytesIO()), 1,
                         task_type=lambda _:state)
        scopes = {k.task: v for k, v in state.states.items()}
        self.assertEqual(scopes['i'].disagreements, 1)
        self.assertEqual(scopes['r'].disagreements, 0)
        self.assertFalse(state.retired)
