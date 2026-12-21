"""Regression tests for the serial profile and both stored observer streams."""
from copy import deepcopy
from unittest import TestCase

from . import eve_serial as s, eve_serial_score as audit
from ..task_assignment import EXECUTION
from ..task_replay import COMPLETION, TaskPhaseObserver
from ..task_refresh import required_references
from ..task_support import support_blocks
from ..task_stream import WORK_VERSION


class SerialTests(TestCase):
    key = ('executor', 's', 'one', 'pages', 'clock', 'a')

    def setUp(self):
        self.obs = s.new_pair(self.key)['serial']

    def batch(self, v, p='q0'):
        t = 10*v
        tok = str(v)
        r = dict(operation=tok, version=v, nonce='queue'+tok, resource=s.resource(p), parts=0)
        batch = s.assertions(self.key, tok, v, t, p, 'healthy')
        batch.append(s.census(self.key, dict(reply=r, sent_ns=t)))
        batch.append(s.current(self.key, dict(reply=dict(r, nonce='execution'+tok), sent_ns=t+1)))
        return batch

    def send(self, events, arrival):
        for event in events:
            s.feed(self.obs, event, arrival)

    def test_isolation(self):
        for name in ('owner', 'service', 'assignment', 'duplicate'):
            sources = deepcopy(s.SERIAL)
            if name == 'duplicate':
                sources[name] = sources['execution']
            else:
                sources[name]['kinds'].append(EXECUTION)
            with self.assertRaises(ValueError):
                TaskPhaseObserver(self.key, sources, measured_work=True)
        for changes in (dict(operation_version=True), dict(phase='q0'), dict(task_id='b'),
                        dict(operation_id=''), dict(operation_version=0)):
            receipt = self.batch(1)[-1]
            receipt['body'].update(changes)
            with self.assertRaises(ValueError):
                self.send([receipt], 12)

    def test_clock_and_required_references(self):
        for phase in s.PHASES:
            sources = deepcopy(s.SERIAL)
            sources['execution']['max_age_ns'] = 5
            self.obs = TaskPhaseObserver(self.key, sources, measured_work=True)
            events = self.batch(1, phase)
            self.send(events[:-1], 12)
            self.send(events[-1:], 13)
            self.assertEqual(self.obs.decide(13)['reason'], 'missing_execution')
            live = self.obs.decide(14)
            self.assertEqual(live['phases'], [phase])
            self.assertIn('execution1', required_references(live))
            self.assertEqual(support_blocks(dict(live, type='decision', observer_profile=WORK_VERSION)), [])
            self.assertEqual(live['valid_until_ns'], 16)
            self.assertEqual(self.obs.decide(16)['reason'], 'expired_execution')

    def test_version_gap_and_late_contamination(self):
        self.send(self.batch(1), 12)
        self.send(self.batch(3, 'q5'), 32)
        self.assertEqual(self.obs.decide(33)['reason'], 'incomplete_serial_history')
        self.send(self.batch(2, 'q3'), 34)
        self.assertEqual(self.obs.decide(35)['phases'], ['q5'])
        extra = self.batch(1, 'q1')[0]
        extra['evidence_id'] = 'another'
        self.send([extra], 36)
        self.assertEqual(self.obs.decide(37)['reason'], 'context_mismatch')

    def test_expired_history_is_still_checked(self):
        for omit in (True, False):
            sources = deepcopy(s.SERIAL)
            sources['assignment']['max_age_ns'] = 8
            self.obs = TaskPhaseObserver(self.key, sources, measured_work=True)
            self.send(self.batch(1, 'q3')[int(omit):], 12)
            self.send(self.batch(2, 'q0'), 22)
            row = self.obs.decide(23)
            self.assertEqual(row['phases'], list(s.PHASES) if omit else ['q0'])

    def test_two_current_tokens_and_wrong_receipt(self):
        for partial in (True, False):
            self.obs = s.new_pair(self.key)['serial']
            events = self.batch(1)
            body = events[-2]['body']
            body['items'].append(dict(body['items'][0], operation_id='other'))
            body['complete'] = not partial
            self.send(events, 12)
            self.assertEqual(self.obs.decide(14)['reason'], 'overlapping_execution')
        self.obs = s.new_pair(self.key)['serial']
        self.send(self.batch(1), 12)
        receipt = self.batch(1)[-1]
        receipt['body']['operation_version'] = 2
        with self.assertRaises(ValueError):
            self.send([receipt], 12)

    def test_no_revival_or_early_execution(self):
        for when in (9, 20):
            self.obs = s.new_pair(self.key)['serial']
            self.send(self.batch(1), 12)
            self.send(self.batch(2, 'q3'), 22)
            event = self.batch(1)[-1]
            event['evidence_id'] = 'new'
            event['body']['asof_ns'] = when
            self.send([event], 23)
            self.assertEqual(self.obs.decide(24)['reason'], 'conflicting_execution')

    def test_terminal_precedence(self):
        sources = dict(s.SERIAL, done=dict(kinds=[COMPLETION], max_age_ns=3))
        self.obs = TaskPhaseObserver(self.key, sources, measured_work=True)
        self.send(self.batch(1), 12)
        self.obs.receive('finish', 'done', dict(s.run.binding_fields(self.key),
                         kind=COMPLETION, source_id='done', asof_ns=13), 14)
        self.send(self.batch(2), 22)
        self.assertEqual(self.obs.decide(23)['task_applicability'], 'closed')

    def test_both_arms_against_guest_and_host(self):
        docs = audit.load()
        report = audit.score(*docs)
        self.assertEqual(report, s.run.parse((audit.ROOT / 'summary.json').read_bytes()))
        self.assertEqual(report['totals']['overlapping'], 360)
        self.assertEqual(report['exploratory_conflicts']['maximum_fit'], 74)
        groups = report['groups']
        for case in s.CONDITIONS:
            for step in (0, 1):
                g = groups[f'{case}/{step}']
                self.assertEqual(g['baseline']['unresolved'], 60)
                right = case == 'healthy' or case == 'delayed' and step == 1
                self.assertEqual(g['serial']['both_timely'], 60 if right else 0)
                self.assertEqual(g['serial']['wrong'], 60 if case == 'common' else 0)
                self.assertEqual(g['serial']['covered'], 0 if case == 'common' else 60)
        ticks = docs[-1]
        ticks[0]['decisions']['serial']['row']['phases'] = []
        with self.assertRaisesRegex(ValueError, 'reproduce'):
            audit.score(*docs)
