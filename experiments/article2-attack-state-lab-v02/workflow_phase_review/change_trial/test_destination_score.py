"""Synthetic records only. Neither live collection nor a particular trial archive is required."""
import unittest

from . import destination_score as score, run


class DestinationScoreTests(unittest.TestCase):
    def setUp(self):
        self.key = ('node', 'session', 'boot', 'resource', 'clock', 'task')
        self.first = dict(binding=list(self.key[:5]), task_id=self.key[5], operation_id='token',
                          kind='first', received_ns=12, sha256=run.digest(b'part0'))
        self.final = dict(self.first, kind='final', received_ns=22, sha256=run.digest(b'part0part1part2'))
        self.logs = {'service': run.encode(self.first), 'exercise': run.encode(self.final)}
        self.op = dict(resource='directory', operation_id='token', start_ns=10, start_order=1, end_ns=21,
                       units=[dict(finished_ns=11)], admission=dict(order=2, available_ns=13,
                       operation_id='token', route='service', received_ns=12, sha256=self.first['sha256']))
        self.row = dict(evidence_ids=['current', 'old'], context_only_evidence_ids=['current'],
                        work_evidence_ids=['old'], phases=['q0'], context_only_phases=['q0'],
                        tick_ns=14, work_evidence_used=False)
        self.check = dict(order=3, stream_phase='q0', owner_phase=None, confirmation_order=2,
                          required_phase='q0', confirmed_phase='q0')

    def test_final_recipient_is_the_only_label_even_if_confirmation_was_received(self):
        receipts = score.receipts(self.logs, 23)
        first, final = score.audit_operation(receipts, self.key, self.op, 4, 'redirect')
        self.assertFalse(receipts)
        self.assertEqual((first['route'], final['route']), ('service', 'exercise'))
        labels = score.label(final['route'], self.op['resource'])
        values = score.check_use(self.check, self.row, self.op, {'current'})
        self.assertEqual(score.classify(values, labels, 'active'),
                         dict(owner='unknown', required='wrong', confirmed='wrong'))
        self.assertEqual(score.label('exercise', 'file'), 'q5')
        self.assertIsNone(score.label(None, 'file'))

    def test_missing_final_or_withheld_admission_is_not_inferred(self):
        self.logs['exercise'] = b''
        self.op['admission'] = None
        _, final = score.audit_operation(score.receipts(self.logs, 23), self.key, self.op, 4, 'no_confirmation')
        self.assertIsNone(final)
        self.check.update(confirmation_order=None, confirmed_phase=None)
        values = score.check_use(self.check, self.row, self.op, {'current'})
        self.assertIsNone(values['confirmed'])
        counts = score.summary()['required']
        score.account(counts, 'unknown_destination_issued', 'unknown_destination', None, 'q0', False)
        self.assertEqual((counts['right'], counts['unknown_destination'], counts['issued_without_truth']),
                         (0, 1, 1))

    def test_duplicate_foreign_mistimed_or_altered_data(self):
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            score.receipts(dict(self.logs, exercise=run.encode(self.first)), 23)
        for change in (dict(sha256='0'*64), dict(received_ns=10), dict(task_id='foreign')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                logs = dict(self.logs, service=run.encode(dict(self.first, **change)))
                score.audit_operation(score.receipts(logs, 23), self.key, self.op, 4, 'healthy')
        for change in (dict(sha256='0'*64), dict(received_ns=20)):
            with self.subTest(change=change), self.assertRaises(ValueError):
                logs = dict(self.logs, exercise=run.encode(dict(self.final, **change)))
                score.audit_operation(score.receipts(logs, 23), self.key, self.op, 4, 'healthy')
        self.op['admission']['available_ns'] = 11
        with self.assertRaisesRegex(ValueError, 'admission'):
            score.audit_operation(score.receipts(self.logs, 23), self.key, self.op, 4, 'healthy')

    def test_cannot_use_confirmation_from_the_future_or_ignore_required_work(self):
        with self.assertRaisesRegex(ValueError, 'confirmation'):
            score.check_use(dict(self.check, order=1), self.row, self.op, {'current'})
        for change in (dict(work_evidence_used=True), dict(work_evidence_ids=[]),
                       dict(context_only_phases=['q0', 'q1']), dict(work_evidence_ids=['current', 'old'])):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'causal'):
                score.check_use(self.check, dict(self.row, **change), self.op, {'current'})


if __name__ == '__main__':
    unittest.main()
