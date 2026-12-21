from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from . import eve_use as use, eve_effect_score as audit


class ChannelBindingTests(TestCase):
    def setUp(self):
        rows = audit.lines(Path(__file__).with_name('eve_effect_measured') / 'raw.jsonl')
        self.rows = [row for row in rows if row['policy'] == 'retry' and row['condition'] == 'stable'][:2]
        self.lane = next(i for i, row in enumerate(self.rows) if not row['hold'])
        self.row = self.rows[self.lane]
        self.row.update(comparison='channel_bound')
        self.row['transfers'] = self.row['transfers'][:2]
        self.peers = dict(service=object(), exercise=object())

    def test_new_channel_with_same_name_is_held(self):
        use.release(self.rows, self.lane, self.peers, dict(self.peers, service=object()),
                    'service', lambda: self.row['use_ns'])
        self.assertTrue(self.row['hold'])
        self.assertEqual(self.row['check']['reason'], 'recipient_changed')

    def test_changed_destination_is_held(self):
        use.release(self.rows, self.lane, self.peers, self.peers, 'exercise', lambda: self.row['use_ns'])
        self.assertTrue(self.row['hold'])

    def test_release_uses_same_transport(self):
        with patch.object(use.trial, 'dispatch') as send:
            use.release(self.rows, self.lane, self.peers, self.peers, 'service', lambda: self.row['use_ns'])
            self.assertIs(send.call_args.args[0]['service'], self.peers['service'])
        self.assertFalse(self.row['hold'])

    def test_wrong_task_cannot_reuse_permission(self):
        self.row['task'] = self.rows[1-self.lane]['task']
        use.release(self.rows, self.lane, self.peers, self.peers, 'service', lambda: self.row['use_ns'])
        self.assertTrue(self.row['hold'])
