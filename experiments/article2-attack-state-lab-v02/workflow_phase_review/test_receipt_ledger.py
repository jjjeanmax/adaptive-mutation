"""Synthetic, common-clock /10 checks for a peer's ledger during delivery."""
from copy import deepcopy
from itertools import product
from unittest import TestCase

from . import test_lineage_receipt as cuts, test_task_cohort as cohort
from .relation import PHASES


def opposite(phase):
    if phase == 'q0':
        return cohort.peer_claim('anchors', phase='q3')
    return cohort.peer_claim('orders', phase='q0')


class ReceiptLedgerTests(TestCase):
    def assert_delivery(self, phase, extra, *, changed, supported=True):
        initial, refresh = cuts.cuts(phase)
        report = cuts.audit_report(initial, refresh, extra, check_service_conflicts=True)
        self.assertEqual(report['issued'], 1)
        self.assertEqual(report['received'], 1)
        self.assertEqual(report['supported_at_tick'], int(supported))
        self.assertEqual(report['outcomes'], {'changed_support' if changed else 'renewed': 1})
        self.assertEqual(report['observed_disagreements'], int(changed))
        self.assertEqual(report['renewed_by_receipt'], int(not changed))

    def test_strict_prefix_at_tick_and_receipt(self):
        # Decision at 10, new same-task evidence at 12, receipt at 13.
        for phase, arrival in product(PHASES, (9, 10, 12, 13, 14)):
            with self.subTest(phase=phase, arrival=arrival):
                self.assert_delivery(phase, [([opposite(phase)], arrival)],
                                     changed=arrival < 13, supported=arrival >= 10)

    def test_sibling_disagreement_matches_joint_observer(self):
        for phase, complete in product(PHASES, (False, True)):
            with self.subTest(phase=phase, complete=complete):
                initial, refresh = cuts.cuts(phase)
                peer = opposite(phase)
                peer['body']['complete'] = complete
                observer = cohort.joint.Cohort([cohort.KEY, cohort.OTHER], cohort.SOURCES)
                before, = cohort.cut(observer, 10, initial)
                after, = cohort.cut(observer, 13, refresh, [peer])
                self.assertEqual(before['phases'], [phase])
                self.assertEqual(after['conflicts'], ['contradictory_ledger'])
                self.assertEqual(after['phases'], list(PHASES))
                self.assert_delivery(phase, [([peer], 12)], changed=True)

    def test_same_kind_can_repeat_but_not_change(self):
        for phase in ('q0', 'q3', 'q5'):
            source, identifier, time = (('orders', 'ticket', 'approved_ns') if phase == 'q0'
                                        else ('anchors', 'case_ref', 'confirmed_ns'))
            peer = cohort.peer_claim(source, phase=phase)
            self.assert_delivery(phase, [([peer], 12)], changed=False)
            for field, new in ((identifier, 'another'), (time, 1 if phase == 'q0' else 4)):
                with self.subTest(phase=phase, field=field):
                    changed = deepcopy(peer)
                    changed['body']['items'][0][field] = new
                    self.assert_delivery(phase, [([changed], 12)], changed=True)

    def test_incomparable_clock_cannot_clear_a_competing_entry(self):
        for phase in PHASES:
            peer = opposite(phase)
            foreign = deepcopy(peer)
            foreign['body']['binding'][4] += '-other-clock'
            foreign['evidence_id'] += '-other-clock'
            self.assert_delivery(phase, [([peer], 13), ([foreign], 14)],
                                 changed=True, supported=False)

    def test_preexisting_shared_token_does_not_count_as_supported(self):
        for phase, stamp in product(PHASES, (9,10,12,13)):
            with self.subTest(phase=phase, stamp=stamp):
                event = cohort.token_claim('queue')
                stats = cuts.audit_report(*cuts.cuts(phase), [([event], stamp)],
                                          check_service_conflicts=True)
                self.assertEqual(stats['supported_at_tick'], int(stamp>=10))
                self.assertEqual(stats['outcomes'], {'ambiguous_owner' if stamp<13 else 'renewed':1})

    def test_first_witness_survives_silence_repetition_and_reverse_archive_order(self):
        for phase, reverse in product(('q0', 'q3', 'q5'), (False, True)):
            with self.subTest(phase=phase, reverse=reverse):
                peer = opposite(phase)
                empty, repeated = deepcopy(peer), deepcopy(peer)
                empty['evidence_id'] += '-empty'
                empty['body'].update(asof_ns=11, items=[])
                repeated['evidence_id'] += '-again'
                extra = [([peer], 11), ([empty], 12), ([repeated], 14)]
                self.assert_delivery(phase, extra[::-1] if reverse else extra, changed=True)

    def test_unrelated_root_and_earlier_profile(self):
        for phase in ('q0', 'q3', 'q5'):
            peer = opposite(phase)
            peer['body']['items'][0]['root'] = 'unrelated'
            self.assert_delivery(phase, [([peer], 12)], changed=False)
        # The /10 veto must not silently change the previous file-only diagnostic.
        for phase in ('q3', 'q5'):
            legacy = cuts.audit_report(*cuts.cuts(phase), [([opposite(phase)], 12)])
            self.assertEqual(legacy['outcomes'], {'renewed': 1})
