from copy import deepcopy
from unittest import TestCase

from . import eve_revocation as v, test_eve_mandate as support
from ..task_mandate import REVIEW
from ..relation import PHASES
from ..task_replay import TaskPhaseObserver
from ..task_stream import WORK_VERSION
from ..task_support import support_blocks


class ReviewTests(TestCase):
    def test_renewal_schedule_and_arms(self):
        order = list(v.renewal_schedule())
        self.assertEqual(len(order), 40)
        for i in range(0, 40, 4):
            self.assertEqual({v.DELIVERY[k] for k in order[i:i+4]},
                             {(False, False), (False, True), (True, False), (True, True)})
        arms = v.renewal_pair(support.ScopeTests.key)
        self.assertTrue(arms['strict'].mandates.renew_each_tick)
        self.assertFalse(arms['reviewed'].mandates.renew_each_tick)
        self.assertTrue(all(o.mandates.revocable for o in arms.values()))

    def setUp(self):
        sample = support.ScopeTests()
        self.obs = TaskPhaseObserver(sample.key, v.SOURCES, measured_work=True)
        self.initial = sample.batch()
        for t,e in self.initial:
            v.s.feed(self.obs, e, t)
        self.assertEqual(self.obs.decide(14)['phases'], ['q0'])
        self.progress = deepcopy(self.initial[-3][1])
        self.progress['evidence_id'] = 'second-census'
        self.progress['body']['asof_ns'] = 15
        self.progress['body']['items'][0]['remaining_units'] = 2
        self.review = deepcopy(self.initial[-1][1])
        self.review['evidence_id'] = 'review'
        self.review['body'].update(asof_ns=17,kind=REVIEW,revoked=True)

    def test_both_channels_silent_is_still_ambiguous_to_defender(self):
        # Negative control. A hidden withdrawal remains undetectable on the old prefix.
        self.assertEqual(self.obs.decide(21)['phases'], ['q0'])

    def strict(self):
        cfg = deepcopy(v.SOURCES)
        cfg['mandate']['renew_each_tick'] = True
        obs = TaskPhaseObserver(support.ScopeTests.key, cfg, measured_work=True)
        for t, e in self.initial:
            v.s.feed(obs, e, t)
        self.assertEqual(obs.decide(14)['phases'], ['q0'])
        return obs

    def test_strict_limits_both_silence_and_one_sided_renewal(self):
        self.review['body']['revoked'] = False
        for snapshot in (True, False):
            for approval in (True, False):
                obs = self.strict()
                if snapshot:
                    v.s.feed(obs, self.progress, 16)
                if approval:
                    v.s.feed(obs, self.review, 18)
                row = obs.decide(20)
                self.assertEqual(row['phases'], ['q0'] if snapshot and approval else list(PHASES))
                if not snapshot:
                    self.assertEqual(row['reason'], 'stale_scope_tick')
                self.assertEqual(obs.decide(21)['phases'], list(PHASES))

    def test_delayed_approval_and_reopening_after_revocation(self):
        for withdrawn in (False, True):
            obs = self.strict()
            v.s.feed(obs, self.progress, 16)
            self.assertEqual(obs.decide(20)['reason'], 'stale_scope_check')
            self.review['body']['revoked'] = withdrawn
            v.s.feed(obs, self.review, 21)
            self.assertEqual(obs.decide(22)['reason'], 'revoked_mandate' if withdrawn else 'stale_scope_tick')
            newer = deepcopy(self.progress)
            newer['body']['asof_ns'] = 23
            newer['evidence_id'] = 'updated-census'
            v.s.feed(obs, newer, 24)
            new = deepcopy(self.review)
            new['evidence_id'] = 'next-review'
            new['body'].update(revoked=False, asof_ns=25)
            v.s.feed(obs, new, 26)
            row = obs.decide(27)
            self.assertEqual(row['phases'], list(PHASES) if withdrawn else ['q0'])

    def test_renewal_must_be_registered_on_a_review_channel(self):
        for original, field, setting in ((v.m.SOURCES, 'mandate', True), (v.SOURCES, 'service', True),
                                         (v.SOURCES, 'mandate', 1), (v.SOURCES, 'mandate', False)):
            cfg = deepcopy(original)
            cfg[field]['renew_each_tick'] = setting
            with self.assertRaises(ValueError):
                TaskPhaseObserver(support.ScopeTests.key, cfg, measured_work=True)

    def test_adverse_review_alone_retires_q0(self):
        v.s.feed(self.obs, self.review, 18)
        row = self.obs.decide(21)
        self.assertEqual(row['phases'], list(PHASES))
        self.assertEqual(row['reason'], 'revoked_mandate')
        self.assertFalse(row['work_evidence_used'])
        self.assertIsNone(row['valid_until_ns'])

    def test_notice_excludes_other_operation_or_tick_and_reopening(self):
        cfg = deepcopy(v.STRICT)
        cfg['mandate']['report_withdrawal'] = True
        for mode in ('valid','other','positive','foreign_ticket'):
            obs = TaskPhaseObserver(support.ScopeTests.key,cfg,measured_work=True)
            for t, e in self.initial:
                v.s.feed(obs,e,t)
            self.assertNotIn('withdrawal_notice',obs.decide(14))
            event = deepcopy(self.review)
            if mode == 'other':
                event['body']['operation_id'] = 'another'
            elif mode == 'foreign_ticket':
                event['body']['ticket'] = 'foreign'
            elif mode == 'positive':
                event['body']['revoked'] = False
            v.s.feed(obs,event,18)
            self.assertNotIn('withdrawal_notice',obs.decide(18))
            answer = obs.decide(19)
            self.assertEqual('withdrawal_notice' in answer, mode == 'valid')
            self.assertEqual(answer['phases'],list(PHASES))
            if mode == 'valid':
                self.assertEqual(answer['withdrawal_notice']['available_ns'], 18)
                self.assertTrue(set(answer['withdrawal_notice']['evidence_ids']) <= set(answer['evidence_ids']))
                again = deepcopy(event)
                again['evidence_id'] = 'new'
                again['body'].update(asof_ns=20,revoked=False)
                v.s.feed(obs,again,21)
                self.assertNotEqual(obs.decide(23)['phases'],['q0'])

    def test_review_arrival_is_exclusive(self):
        v.s.feed(self.obs, self.progress, 16)
        v.s.feed(self.obs, self.review, 19)
        self.assertEqual(self.obs.decide(19)['reason'], 'stale_scope_check')
        self.assertEqual(self.obs.decide(20)['reason'], 'revoked_mandate')
        changed = deepcopy(self.review)
        changed['body']['revoked'] = False
        with self.assertRaises(ValueError):
            v.s.feed(self.obs, changed, 21)

    def test_review_requires_own_operation_and_boolean(self):
        self.review['body']['revoked'] = 1
        with self.assertRaises(ValueError):
            v.s.feed(self.obs, self.review, 18)
        self.review['body'].update(revoked=False,operation_id='other')
        v.s.feed(self.obs, self.review, 19)
        self.assertEqual(self.obs.decide(20)['reason'], 'review_mismatch')

    def test_positive_review_cannot_cover_later_snapshot(self):
        self.review['body']['revoked'] = False
        v.s.feed(self.obs, self.progress, 16)
        v.s.feed(self.obs, self.review, 18)
        row = dict(self.obs.decide(20), type='decision', issued_ns=21, observer_profile=WORK_VERSION)
        self.assertEqual(row['phases'], ['q0'])
        self.assertEqual(support_blocks(row), [])
        later = deepcopy(self.progress)
        later['body']['asof_ns'] = 21
        later['body']['items'][0]['remaining_units'] = 1
        later['evidence_id'] = 'final-census'
        v.s.feed(self.obs,later,22)
        self.assertEqual(self.obs.decide(23)['reason'], 'stale_scope_check')
