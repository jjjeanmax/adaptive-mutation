import unittest
from hashlib import sha256

from .score import CONTENTS, PHASES, audit_pair, order_at, summarize


def fixture():
    binding = ['local-service', 'session', 'epoch', 'booked/task', 'clock']
    content = sha256(CONTENTS).hexdigest()
    pred = dict(index=0, condition='ended_after_probe_before_use', task_id='task', clock='clock',
                binding=binding, request_id='nonce', snapshot_ns=20, tick_ns=30, issued_ns=31,
                received_ns=32, request_sent_ns=40, used_ns=80, initial_phases=['q5'],
                probe_reply=dict(binding=binding, task_id='task', request_id='nonce', source_ns=45,
                                 received_ns=48, active=True),
                decisions=dict(baseline=['q5'], probe=['q5'], unavailable=PHASES),
                reasons=dict(baseline='supported_at_observed_cutoff', probe='probe_confirmed_active',
                             unavailable='probe_unavailable'))
    ref = dict(index=0, prediction_sha256='digest', prediction_fixed_ns=90, reference_opened_ns=92,
               binding=binding, task_id='task', service_begin_ns=16, service_end_ns=80, read_begin_ns=18,
               read_end_ns=78, caller_begin_ns=10, caller_end_ns=84, bytes_read=len(CONTENTS),
               content_sha256=content, service_bytes_read=len(CONTENTS), service_content_sha256=content,
               suppressed_finish=dict(kind='finish', task_id='task', binding=binding, seq=3, source_ns=80))
    return pred, ref


def evaluate(pred, ref):
    return audit_pair(0, pred['condition'], 'clock', pred, ref, 'digest')


class ArchiveAudit(unittest.TestCase):
    def test_completion_at_use_and_caller_still_active(self):
        row = evaluate(*fixture())
        self.assertEqual(row['active_at_use'], {'service': False, 'caller': True})
        self.assertEqual(row['observed_order']['service'], 'ended_after_probe_before_use')
        metrics = summarize([row])
        self.assertEqual(metrics['endpoints']['service/all/probe']['ended_retained'], 1)
        self.assertEqual(metrics['endpoints']['caller/all/probe']['active_retained'], 1)
        self.assertEqual(metrics['endpoints']['service/all/unavailable']['ended_withheld'], 1)
        self.assertEqual(row['timings_ns'], {'request_to_reply': 8, 'status_to_use': 35})

    def test_observed_order_independent_of_assignment(self):
        pred, ref = fixture()
        pred['condition'] = 'ended_before_probe'
        self.assertNotEqual(evaluate(pred, ref)['observed_order']['service'], pred['condition'])
        self.assertEqual(order_at(10, 44, 40, 45, 80), 'ended_during_probe_before_status')

    def test_reject_foreign_reply_changed_nonce_or_corrupt_readback(self):
        for area, key, value in [('reply', 'binding', ['foreign']), ('reply', 'request_id', 'wrong'),
                                 ('reply', 'received_ns', 81), ('ref', 'service_content_sha256', 'bad'),
                                 ('ref', 'prediction_fixed_ns', 93), ('ref', 'prediction_sha256', 'bad')]:
            with self.subTest(field=key):
                pred, ref = fixture()
                target = pred['probe_reply'] if area == 'reply' else ref
                target[key] = value
                with self.assertRaises(ValueError):
                    evaluate(pred, ref)

    def test_visible_inactive_status_never_counts_as_retained(self):
        pred, ref = fixture()
        ref.update(service_end_ns=40, read_end_ns=35)
        ref['suppressed_finish']['source_ns'] = 40
        pred['probe_reply']['active'] = False
        with self.assertRaises(ValueError):
            evaluate(pred, ref)
        pred['decisions']['probe'] = PHASES
        pred['reasons']['probe'] = 'probe_reports_inactive'
        row = evaluate(pred, ref)
        self.assertEqual(row['observed_order']['service'], 'ended_before_probe')
        self.assertFalse(row['retained']['probe'])


if __name__ == '__main__':
    unittest.main()
