"""Synthetic subgroup checks. No independent incident labels are used here."""
from collections import Counter
from copy import deepcopy
import json
import unittest

from .evaluate import PHASES
from .incident_requirements import assess
from .matched_risk import _summary


PLAN = dict(min_timely_singleton_fraction=[4, 5], max_truth_exclusion_fraction=[1, 20],
            min_confirmed_transition_fraction=[4, 5], max_transition_delay_ns=10)


def ticks(n, current=None, excluded=0, unresolved=0, missing=0, receipts=None):
    return Counter(ticks=n, current=n if current is None else current, excluded=excluded,
                   unresolved=unresolved, missing=missing,
                   received=n-unresolved if receipts is None else receipts)


def endpoint_row(values, unknown=0):
    arm = _summary(values)
    return dict(known_phase_ticks=arm.pop('known_phase_ticks'), unknown_phase_ticks=unknown,
                combined=arm)


def transition(n, confirmed):
    return dict(transitions=n, combined=dict(confirmed=confirmed))


def inputs(*, first=None, mixed=None, small_control=None, unknown=0):
    # One incident has no transitions and only one phase. The large incident
    # would mask failures in either the smaller incident or its q0 control.
    by_group = {'alpha-secret': {'q3': first if first is not None else ticks(20)},
                'beta-secret': {p: ticks(100) for p in PHASES[1:]},
                'office-small': {'q0': small_control if small_control is not None else ticks(20)},
                'office-wide': {'q0': ticks(400)}}
    if mixed is not None:
        by_group['alpha-secret']['q0'] = mixed
    grouped = {g: endpoint_row(sum(v.values(), Counter()), unknown if g == 'alpha-secret' else 0)
               for g, v in by_group.items()}
    phases = {p: endpoint_row(sum((v.get(p, Counter()) for v in by_group.values()), Counter()))
              for p in PHASES}
    incidents = {}
    for g in ('alpha-secret', 'beta-secret'):
        values = by_group[g]
        incident_ticks = {p: values.get(p, Counter()) for p in PHASES[1:]}
        scope = {}
        for p in ('q3', 'q5'):
            n = incident_ticks[p]['ticks']
            scope[p] = dict(_summary(ticks(200 if n else 0)), incident_ticks=n,
                            eligible_incident_ticks=n, matched_incident_ticks=n,
                            unmatched_incident_ticks=0)
        incidents[g] = dict(all=_summary(sum(incident_ticks.values(), Counter())),
                            per_phase={p: _summary(v) for p, v in incident_ticks.items()},
                            same_scope_q0=scope)
    endpoint = dict(per_group=grouped, per_phase=phases, all=dict(unknown_phase_ticks=unknown))
    transitions = dict(per_group={'beta-secret': transition(20, 17)}, all=transition(20, 17),
                       max_transition_delay_ns=10)
    return endpoint, PLAN, dict(per_incident=incidents), transitions


class IncidentRequirementsTests(unittest.TestCase):
    def test_exact_limits_absent_classes_unknown_ticks_and_no_name_export(self):
        args = inputs(first=ticks(20, 16, 1), small_control=ticks(20, 16, 1), unknown=50)
        before = deepcopy(args)
        output = assess(*args)
        self.assertEqual(args, before)
        self.assertEqual(output, dict(missing=[], failed=[], unresolved=[], summary=dict(
            incident_groups=2, control_groups=2, incident_phase_cells=6, ordinary_cells=2,
            same_scope_cells=3, transition_groups=1, unknown_phase_ticks=50,
            failed_cells=0, unresolved_cells=0, missing_cells=0)))
        for g in args[0]['per_group']:
            self.assertNotIn(g, json.dumps(output))

    def test_pooling_would_hide_two_failures(self):
        args = inputs(first=ticks(20, 15, 2), small_control=ticks(20, 16, 2))
        for p in ('q0', 'q3'):
            self.assertEqual(args[0]['per_phase'][p]['combined']['status'], 'meets_targets')
        result = assess(*args)
        self.assertFalse(result['missing'])
        self.assertCountEqual(result['failed'], ['incident:1:q3:current_correct',
                            'incident:1:q3:truth_exclusion', 'control:1:q0:truth_exclusion'])
        self.assertEqual(result['summary']['failed_cells'], 2)

    def test_mixed_group_q0_checked_separately_and_receipt_bounds_preserved(self):
        args = inputs(mixed=ticks(20, 15, 1, unresolved=1, missing=1))
        self.assertEqual(args[0]['per_group']['alpha-secret']['combined']['status'], 'meets_targets')
        result = assess(*args)
        self.assertEqual(result['failed'], [])
        self.assertCountEqual(result['unresolved'],
                              ['incident:1:q0:current_correct', 'incident:1:q0:truth_exclusion'])
        self.assertEqual(result['summary']['ordinary_cells'], 3)
        self.assertEqual(result['summary']['unresolved_cells'], 1)
        failed = assess(*inputs(mixed=ticks(20, 15, 2)))
        self.assertCountEqual(failed['failed'],
                              ['incident:1:q0:current_correct', 'incident:1:q0:truth_exclusion'])

    def test_complete_known_absence_and_no_receipts_cannot_pass(self):
        result = assess(*inputs(first=ticks(0), unknown=20, small_control=ticks(0)))
        self.assertCountEqual(result['missing'],
                              ['incident:1:no_incident_ticks', 'control:1:q0:no_known_ticks'])
        result = assess(*inputs(first=ticks(1, 0, unresolved=1, receipts=0)))
        self.assertIn('incident:1:q3:no_receiver_evidence', result['missing'])
        self.assertEqual(result['unresolved'], ['incident:1:q3:current_correct'])

    def test_scope_quality_and_support_independent_of_incident_accuracy(self):
        args = inputs()
        cell = args[2]['per_incident']['alpha-secret']['same_scope_q0']['q3']
        cell.update(_summary(ticks(20, 16, 2)))
        self.assertEqual(assess(*args)['failed'], ['incident:1:same_scope_q0:q3:truth_exclusion'])
        cell.update(_summary(ticks(20, 15, 0, unresolved=1)))
        self.assertEqual(assess(*args)['unresolved'], ['incident:1:same_scope_q0:q3:current_correct'])
        cell.update(matched_incident_ticks=19, unmatched_incident_ticks=1)
        self.assertIn('incident:1:same_scope_q0:q3:incomplete_matching', assess(*args)['missing'])

    def test_unconfirmed_transition_cannot_be_hidden_by_larger_incident(self):
        args = inputs()
        report = args[3]
        report['per_group']['alpha-secret'] = transition(1, 0)
        report['all'] = transition(21, 17)
        self.assertGreaterEqual(17 * 5, 21 * 4)
        self.assertEqual(assess(*args)['failed'], ['incident:1:transitions:confirmed'])
        report['per_group'].pop('alpha-secret')
        self.assertIn('groups:inconsistent_transitions', assess(*args)['missing'])

    def test_absent_or_inconsistent_audits(self):
        endpoint, plan, matched, changes = inputs()
        self.assertTrue(assess(endpoint, plan, None, changes)['missing'])
        self.assertTrue(assess(endpoint, plan, matched, None)['missing'])
        endpoint['per_phase']['q3']['known_phase_ticks'] += 1
        self.assertIn('groups:q3:inconsistent_counts', assess(endpoint, plan, matched, changes)['missing'])
        del matched['per_incident']['alpha-secret']['per_phase']['q3']
        self.assertIn('groups:invalid_group_audit', assess(endpoint, plan, matched, changes)['missing'])
