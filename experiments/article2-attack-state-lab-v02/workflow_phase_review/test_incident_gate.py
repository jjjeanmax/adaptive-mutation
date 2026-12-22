"""Synthetic archives only. No timing or incident recognition claim."""
from copy import deepcopy
from hashlib import sha256
import json
import unittest

from . import external_gate as gate, test_task_lineage as v, test_incident_requirements as g
from .holder_report import aggregate, check
from .matched_controls import QueueControls
from .secondary_controls import audit_use


def old_order(a, b):
    root = v.find(b, 'dispatch')['items'][0]['root']
    v.find(a, 'orders')['items'].append(dict(root=root, ticket='shared', approved_ns=1))


def owner(trial):
    root = trial.case.root
    pins = [sha256((root/name).read_bytes()).hexdigest() for name in (
        'external_plan.json', 'manifest.json', 'cohort_attestation.json', 'predictions.jsonl',
        'receiver.json', 'primary_records.json')]
    return check(root, '1'*40, pins)


class LedgerTests(unittest.TestCase):
    def test_conflict_for_current_root_only(self):
        for p in v.PHASES[1:]:
            a, b = v.sample('q0'), v.sample(p, 2)
            old_order(a, b)
            obs = v.TaskPhaseObserver(v.KEY, v.SOURCES, measured_work=True)
            v.feed(obs, a, 9)
            first = obs.decide(10)
            saved = deepcopy(first)
            self.assertEqual(first['phases'], ['q0'])
            v.feed(obs, b, 19)
            result = obs.decide(20)
            self.assertEqual(result['phases'], ['q0', p])
            self.assertEqual(result['lineage_status'], 'conflict')
            self.assertIsNone(result['valid_until_ns'])
            self.assertTrue({'job-1-orders', 'job-2-anchors'} <= set(result['evidence_ids']))
            v.feed(obs, v.sample(p, 3), 29)
            self.assertEqual(obs.decide(30)['phases'], [p])
            self.assertEqual(first, saved)

    def test_partial_and_late_record_cutoff(self):
        for complete in (True, False):
            a, b = v.sample('q0'), v.sample('q3', 2)
            old_order(a, b)
            v.find(a, 'orders')['complete'] = complete
            obs = v.TaskPhaseObserver(v.KEY, v.SOURCES, measured_work=True)
            v.feed(obs, [e for e in a if e['source_id'] != 'orders'], 9)
            obs.decide(10)
            v.feed(obs, b, 19)
            v.feed(obs, [e for e in a if e['source_id'] == 'orders'], 20)
            earlier = obs.decide(20)
            self.assertEqual(obs.decide(21)['phases'], ['q0', 'q3'])
            self.assertEqual(earlier['phases'], ['q3'])
            self.assertNotIn('job-1-orders', earlier['evidence_ids'])

    def test_repeated_claim_and_different_claim(self):
        for ticket in ('ticket', 'other'):
            a, b = v.sample('q3'), v.sample('q0', 2)
            claim = v.find(b, 'orders')['items'][0]
            claim['approved_ns'] = 1
            v.find(a, 'orders')['items'].append(dict(claim, ticket=ticket))
            obs = v.TaskPhaseObserver(v.KEY, v.SOURCES, measured_work=True)
            v.feed(obs, a, 9)
            obs.decide(10)
            v.feed(obs, b, 19)
            row = obs.decide(20)
            self.assertEqual(row['lineage_status'], 'ordered' if ticket == 'ticket' else 'conflict')
            self.assertEqual(len(row['phases']) == 1, ticket == 'ticket')


class IncidentGateTests(unittest.TestCase):
    def test_many_ticks_on_one_sample_count_once_in_unit_summary(self):
        controls = QueueControls()
        comparable, incidents, membership, labels = {}, {}, {}, {}
        signature = ('B', 3, 2)
        for p in ('q0', 'q3', 'q5'):
            key = (*v.KEY[:-1], p)
            membership[key] = p
            labels[key] = [(0, 40, 'benign' if p == 'q0' else 'incident', p, 'ref')]
            for tick in (10, 11):
                slot = key, tick
                controls.samples[key].append((tick, 7, p, signature))
                controls.uses[slot] = ('same',)
                if p == 'q0':
                    comparable[slot] = (('q3', 'q5'), signature)
                else:
                    incidents[slot] = signature
        _, use = audit_use(controls, comparable, incidents, membership, {'q0':'ordinary_control'}, labels)
        self.assertEqual(use['guaranteed_disjoint_matches'], dict(q3=0, q5=0))
        for p, counts in use['common_support_units'].items():
            self.assertEqual(counts, dict(tasks=1, operations=1, snapshots=1))
            self.assertEqual(use['ticks'][p]['identified'], 2)

    def archive(self, transform, profile=gate.INCIDENT_PROFILE):
        fixture = v.flow.SecondaryFlowTests()
        self.addCleanup(fixture.doCleanups)
        return fixture.build_archive(registry=v.SOURCES, transform=transform, profile=profile)

    def test_archive_and_anonymous_summary(self):
        trial = self.archive(v.linked)
        report = trial.score()
        self.assertEqual(report['status'], 'observed_cohort_meets_criteria')
        self.assertTrue(report['matched_risk']['same_scope_diagnostic']['affects_gate_verdict'])
        summary = owner(trial)
        self.assertEqual(summary, aggregate(report))
        self.assertEqual(summary['group_audit']['incident_groups'], 2)
        self.assertEqual(summary['group_audit']['incident_phase_cells'], 5)
        self.assertEqual(summary['common_support_units']['q3'], dict(tasks=1, operations=1, snapshots=1))
        self.assertTrue(all(type(x) is int for x in summary['group_audit'].values()))
        self.assertFalse(any(k in json.dumps(summary) for k in ('left','right','object','clock','task_id')))
        earlier = self.archive(v.linked, gate.LINEAGE_USE_PROFILE).score()
        self.assertNotIn('group_audit', earlier)
        self.assertFalse(earlier['matched_risk']['same_scope_diagnostic']['affects_gate_verdict'])

    def test_cross_task_and_cross_version_ledger_disagreements(self):
        for task in ('first', 'second'):
            def change(series):
                batch = v.linked(series)
                reg = batch[0]['body']
                if reg['operation_version'] == 1 and reg['task_id'] == task:
                    v.find(batch,'orders')['items'].append(
                        dict(root='first-3-invocation', ticket='ok', approved_ns=1))
                return batch

            trial = self.archive(change)
            report = trial.score()
            self.assertEqual(report['missing'], ['inconsistent_invocation_ledger'])
            self.assertIsNone(report['known_phase_ticks'])
            self.assertEqual(owner(trial), dict(status='not_evaluable', invalid_submission=True))

    def result(self, profile, first, incomplete=False):
        endpoint, plan, risk, transitions = g.inputs(first=first)
        phases = endpoint['per_phase']
        endpoint['all']['known_phase_ticks'] = sum(s['known_phase_ticks'] for s in phases.values())
        endpoint.update(timing_mode='live', receiver_sha256='1'*64)
        matching = dict(summary=dict(status='matched', common_strata=1, eligible_control_ticks=400))
        demand = {p:phases[p]['known_phase_ticks'] for p in ('q3', 'q5')}
        for p, n in demand.items():
            matching[p] = dict(matched_ticks=n, unmatched_ticks=0)
        if incomplete:
            demand['q3'] -= 1
        arm = dict(status='meets_targets', known_phase_ticks=400)
        risk['matched_q0'] = dict(all=arm, by_incident_phase={p:dict(arm, code='B') for p in demand},
                                  same_secondary_use=dict(ordinary_by_phase={p:arm for p in demand},
                                                          guaranteed_disjoint_matches=demand))
        return gate.decide(endpoint, dict(plan, profile=profile), [], control_matching=matching,
                           matched_risk=risk, incident_transitions=transitions, lineage=dict(conflicts=[]))

    def test_aggregate_can_hide_failed_incident(self):
        small = g.ticks(20, 15, 2)
        self.assertEqual(self.result(gate.LINEAGE_USE_PROFILE, small)['status'],
                         'observed_cohort_meets_criteria')
        strict = self.result(gate.INCIDENT_PROFILE, small)
        self.assertEqual(strict['status'], 'criteria_not_met')
        self.assertEqual(strict['group_audit']['failed_cells'], 1)
        self.assertEqual(self.result(gate.INCIDENT_PROFILE, g.ticks(20, 16, 1))['status'],
                         'observed_cohort_meets_criteria')

    def test_all_known_ticks_require_disjoint_pairs(self):
        trial = self.result(gate.INCIDENT_PROFILE, g.ticks(20), True)
        self.assertEqual(trial['status'], 'not_evaluable')
        self.assertIn('q3:incomplete_same_use_matching', trial['missing'])
