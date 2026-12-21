from copy import deepcopy
from unittest import TestCase

from . import eve_revocation as v, test_eve_mandate as support
from ..task_mandate import REVIEW
from ..relation import PHASES
from ..task_replay import TaskPhaseObserver
from ..task_stream import WORK_VERSION
from ..task_support import support_blocks


class ReviewTests(TestCase):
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

    def test_adverse_review_alone_retires_q0(self):
        v.s.feed(self.obs, self.review, 18)
        row = self.obs.decide(21)
        self.assertEqual(row['phases'], list(PHASES))
        self.assertEqual(row['reason'], 'revoked_mandate')
        self.assertFalse(row['work_evidence_used'])
        self.assertIsNone(row['valid_until_ns'])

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
