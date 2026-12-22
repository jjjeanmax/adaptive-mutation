"""Synthetic certificates, receipt-time revalidation and consumer isolation."""
from copy import deepcopy
from dataclasses import replace
from unittest import TestCase

from .lab03_bridge import diagnose_task
from .receipt_work import _at_receipt, _origin
from .relation import PHASES
from .task_receiver import decision_digest
from .task_replay import TaskPhaseObserver, read_observation
from .task_secondary import RETURN_FIELDS, SECONDARY_RESULTS, SECONDARY_INPUTS
from .task_service import SERVICE, RESOURCE
from .task_stream import WORK_VERSION
from .task_support import support_blocks
from .test_service_queue import SOURCES, joint, decide
from .test_task_service import IDENTITY, KEY, ORDINARY, event, feed


REGISTRY = dict(SOURCES, **{k: dict(kinds=[k], max_age_ns=40) for k in SECONDARY_INPUTS})


def frames(phase):
    """Same file, caller and queue for both forms of subsequent use and a control."""
    file_use = phase in ('q0', 'q3', 'q5')
    events = joint('q5' if file_use else phase, context=ORDINARY if phase == 'q0' else None)
    returned, consumed = [], []
    if file_use:
        for i in (1, 2):
            key, body = str(i) * 64, str(i + 2) * 64
            returned.append(dict(id='call-1-0', part=i, returned_ns=2*i+1,
                                 key_digest=key, body_digest=body))
            consumed.append(dict(id='call-1-0', part=i, used_ns=2*i+2,
                                 query_digest=key if phase == 'q3' else None,
                                 matches=['obj'] if phase == 'q3' else None,
                                 stored_digest=None if phase == 'q3' else body,
                                 object_id=None if phase == 'q3' else 'obj'))
    for kind, entries in ((RETURN_FIELDS, returned), (SECONDARY_RESULTS, consumed)):
        events.append(event(kind + '-1', kind, 7, kind=kind, operation_id='op-1',
                            operation_version=1, complete=True, items=entries))
    return events


def replay(phase, *, renew=False, extend=False):
    observer = TaskPhaseObserver(KEY, REGISTRY, measured_work=True)
    facts = {}
    def observe(events, at):
        feed(observer, events, at)
        for e in events:
            ref = e['evidence_id']
            facts[ref] = read_observation(KEY, REGISTRY, True, ref, e['source_id'],
                                          e['body'], at, measured_work=True)

    events = frames(phase)
    initial = deepcopy(events)
    if extend:
        for e in initial:
            if e['body']['kind'] in SECONDARY_INPUTS:
                e['body']['items'].pop()
            elif e['source_id'] == 'queue':
                e['body']['items'][0]['remaining_units'] = 2
    observe(initial, 9)
    row = dict(observer.decide(10), type='decision', observer_profile=WORK_VERSION, issued_ns=10)
    if renew:
        next_cut = deepcopy([e for e in events if e['body']['asof_ns'] == 7])
        for e in next_cut:
            e['evidence_id'] += '-fresh'
            e['body']['asof_ns'] = 11
        observe(next_cut, 12)
    return row, facts, observer, observer.decide(13)


class SecondaryCertificates(TestCase):
    def test_six_phases_offline_only(self):
        enrollment = dict(IDENTITY, origin_ns=0, period_ns=10, tick_count=2, end_ns=30,
                          sources=REGISTRY)
        for phase in PHASES:
            with self.subTest(phase=phase):
                row, _, _, _ = replay(phase)
                self.assertEqual(row['phases'], [phase])
                self.assertIs(row['secondary_mode'], True)
                self.assertEqual(support_blocks(row), [])
                if phase != 'q0':
                    self.assertEqual(row['service_evidence'].keys(), SERVICE | {RESOURCE} | SECONDARY_INPUTS)
                receipt = dict(IDENTITY, receiver_clock_domain=KEY[4], tick_ns=10, received_ns=13,
                               observed_phase_sets=dict(context=row['context_only_phases'], combined=[phase]),
                               decision_sha256=decision_digest(row))
                out = diagnose_task(row, enrollment=enrollment, receipt=receipt, now_ns=13)
                self.assertEqual(out['blocking'], ['passive_secondary_only'])
                self.assertIsNone(out['diagnostic_states'])
                self.assertFalse(out['automatic_defender_action_authorized'])
                self.assertEqual(out['actions_executed'], [])
                if phase == 'q0':
                    # The enrolment must still block a decision stripped
                    # of its mode flag, even with a recomputed digest.
                    stripped = dict(row)
                    del stripped['secondary_mode']
                    receipt['decision_sha256'] = decision_digest(stripped)
                    out = diagnose_task(stripped, enrollment=enrollment, receipt=receipt, now_ns=13)
                    self.assertIn('passive_secondary_only', out['blocking'])
                    self.assertIsNone(out['diagnostic_states'])

    def test_no_hybrid_certificates(self):
        for phase in ('q1', 'q2', 'q3', 'q4', 'q5'):
            row, _, _, _ = replay(phase)
            for field in ('secondary_mode', 'service_queue_id'):
                mixed = dict(row)
                del mixed[field]
                self.assertTrue(support_blocks(mixed))
            for field in SECONDARY_INPUTS:
                mixed = deepcopy(row)
                del mixed['service_evidence'][field]
                self.assertTrue(support_blocks(mixed))
            for change in (dict(secondary_mode=1), dict(secondary_code='A'),
                           dict(reason='closed_task_mechanisms'), dict(secondary_code=None),
                           dict(mandate_status='within_mandate')):
                self.assertTrue(support_blocks(dict(row, **change)))
            old = decide(joint(phase))
            self.assertEqual(support_blocks(old), [])
            self.assertTrue(support_blocks(dict(old, secondary_mode=True)))
            if phase in ('q3', 'q5'):
                self.assertTrue(support_blocks(dict(row, reason='paired_service_records')))
        row, _, _, _ = replay('q0')
        self.assertTrue(support_blocks(dict(row, secondary_code='B')))

    def test_both_uses_require_one_fresh_bound_cut(self):
        for phase in ('q3', 'q5'):
            row, facts, observer, view = replay(phase, renew=True)
            self.assertEqual(_origin(row, phase, facts), 'op-1')
            self.assertEqual(_at_receipt(observer, view, row, phase, 'op-1', facts), 'renewed')
            for name in ('execution_evidence_id', 'service_queue_id', *SECONDARY_INPUTS):
                ref = row.get(name) or row['service_evidence'][name]
                changes = [dict(available_ns=10), dict(start_ns=6), dict(end_ns=10)]
                if name != 'service_queue_id':
                    changes += [dict(execution_version=2), dict(work_token='neighbour')]
                for change in changes:
                    altered = dict(facts)
                    altered[ref] = replace(facts[ref], **change)
                    self.assertIsNone(_origin(row, phase, altered))
                new = ref + '-fresh'
                late = dict(facts)
                late[new] = replace(facts[new], available_ns=view['tick_ns'])
                self.assertEqual(_at_receipt(observer, view, row, phase, 'op-1', late), 'changed_support')
            for change in (dict(reason='paired_service_records'), dict(secondary_mode=False),
                           dict(secondary_code='A'), dict(operation_binding=None)):
                self.assertEqual(_at_receipt(observer, dict(view, **change), row, phase, 'op-1', facts),
                                 'changed_support')
            row, facts, observer, view = replay(phase)
            self.assertEqual(_at_receipt(observer, view, row, phase, 'op-1', facts), 'no_post_tick_snapshot')

    def test_receipt_may_extend_but_not_substitute_the_original_prefix(self):
        for phase in ('q3', 'q5'):
            row, facts, observer, view = replay(phase, renew=True, extend=True)
            self.assertEqual(_at_receipt(observer, view, row, phase, 'op-1', facts), 'renewed')
            # Corrupt only the evidence index after replay to check the
            # receipt auditor independently of the observer's own guard.
            for kind in SECONDARY_INPUTS:
                ref = view['service_evidence'][kind]
                item = facts[ref]
                swapped = tuple((('other', part), value) for (_, part), value in item.frame.rows)
                forged = dict(facts)
                forged[ref] = replace(item, frame=replace(item.frame, rows=swapped))
                self.assertEqual(_at_receipt(observer, view, row, phase, 'op-1', forged), 'changed_support')
