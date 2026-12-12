import unittest
from collections import Counter

from .study import ALL, CONDITIONS, MAX_AGE_NS, assess_status, get_schedule


class ConsumerStatusTest(unittest.TestCase):
    def setUp(self):
        self.baseline = {'phases': ['q5']}
        self.args = dict(binding=['file', 'sid', 'epoch', 'scope', 'qpc'], task='task',
                         request_id='request', sent=100, used=130)
        self.reply = dict(binding=self.args['binding'], task_id='task', request_id='request',
                          source_ns=110, received_ns=120, active=True)

    def test_scoped_live_status_and_ended_status(self):
        self.assertEqual(assess_status(self.baseline, self.reply, **self.args),
                         (['q5'], 'probe_confirmed_active'))
        self.reply['active'] = False
        self.assertEqual(assess_status(self.baseline, self.reply, **self.args),
                         (list(ALL), 'probe_reports_inactive'))

    def test_missing_foreign_or_replayed_reply(self):
        self.assertEqual(assess_status(self.baseline, None, **self.args),
                         (list(ALL), 'probe_unavailable'))
        for field in ('binding', 'task_id', 'request_id', 'active'):
            with self.subTest(field=field):
                reply = {**self.reply, field: 'other'}
                self.assertEqual(assess_status(self.baseline, reply, **self.args),
                                 (list(ALL), 'probe_identity_mismatch'))
        for key, value in [('source_ns', 99), ('source_ns', 121), ('received_ns', 131), ('received_ns', True)]:
            with self.subTest(field=key, value=value):
                reply = {**self.reply, key: value}
                self.assertEqual(assess_status(self.baseline, reply, **self.args),
                                 (list(ALL), 'probe_time_invalid'))

    def test_age_endpoints_and_initial_uncertainty(self):
        for excess, expected in [(0, ['q5']), (1, list(ALL))]:
            args = {**self.args, 'used': self.reply['source_ns'] + MAX_AGE_NS + excess}
            phases, reason = assess_status(self.baseline, self.reply, **args)
            self.assertEqual(phases, expected)
        self.assertEqual(assess_status({'phases': list(ALL)}, self.reply, **self.args),
                         (list(ALL), 'baseline_withheld'))

    def test_schedule_is_balanced_and_repeatable(self):
        steps = get_schedule(131226, 8)
        self.assertEqual(Counter(steps), dict.fromkeys(CONDITIONS, 8))
        self.assertEqual(steps, get_schedule(131226, 8))
