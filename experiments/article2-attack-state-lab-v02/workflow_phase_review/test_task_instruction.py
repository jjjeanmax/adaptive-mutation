"""Falsification at controlled times. Artificial receipts only."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest

from . import task_instruction as mod, test_task_intake as old
from .test_task_cohort import OTHER, archive, roster

KEY, POLICY = old.KEY, old.POLICY


def reduced(q='q3', agrees=True, key=KEY):
    records = old.pair(q, agrees, key)
    e = records[0][1]
    e['body'] = {k: e['body'][k] for k in mod.INSTRUCTION}
    return records


def guard(keys=(KEY,)):
    return mod.Instructions(keys, old.SOURCES, POLICY)


def apply(series, controls, tick=10, observer=None):
    return old.apply(series, controls, tick, observer or guard())


class TestPrior(unittest.TestCase):
    def test_all_mechanisms_crossed_with_purpose_and_destination(self):
        for q in old.PHASES[1:]:
            for regular in (False, True):
                frame = old.linked(old.flow.stream(q, context=old.ORDINARY)) if regular else old.sample(q)
                for agrees in (False, True):
                    row = apply(frame, reduced(q, agrees))
                    self.assertFalse(row['automatic_defender_action_authorized'])
                    self.assertIsNone(row['issued_ns'])
                    if regular == agrees:
                        self.assertEqual(row['phases'], ['q0' if regular else q])
                        self.assertTrue(row['destination_consistent'])
                        self.assertEqual(row['valid_until_ns'], 21)
                    else:
                        self.assertEqual(row['phases'], ['q0', q])
                        self.assertIsNone(row['valid_until_ns'])

    def test_ledger_absence_and_single_source_do_not_supply_purpose(self):
        for q in old.PHASES[1:]:
            for side in reduced(q, False):
                self.assertEqual(apply(old.sample(q), [side])['phases'], ['q0', q])
            series = old.sample(q)
            for source in ('orders', 'anchors'):
                old.find(series, source)['items'] = []
            for agrees in (False, True):
                self.assertEqual(apply(series, reduced(q, agrees))['phases'], ['q0', q])

    def test_disallow_execution_fields_at_origin(self):
        for field in ('action', 'tx', 'process', 'operation_id', 'operation_version',
                      'client', 'job', 'phase', 'truth'):
            controls = reduced()
            controls[0][1]['body'][field] = 'unexpected'
            row = apply(old.sample('q0'), controls)
            self.assertEqual(row['phases'], list(old.PHASES))
            self.assertEqual(row['reason'], 'invalid_registration')

    def test_receiver_and_order_identity_are_independently_required(self):
        for side, fields in ((0, ('ticket', 'endpoint', 'root')),
                             (1, ('root', 'job', 'process', 'tx', 'client', 'endpoint', 'target'))):
            for field in fields:
                records = reduced()
                records[side][1]['body'][field] = 'other-id'
                row = apply(old.sample('q0'), records)
                self.assertEqual(row['phases'], ['q0', 'q3'], field)
        records = reduced('q5', False)
        records[1][1]['body']['target'] = 'another-object'
        self.assertEqual(apply(old.sample('q5'), records)['reason'], 'unconfirmed_destination')

    def test_shared_ticket_or_root_and_wrong_task(self):
        for field in ('root', 'ticket'):
            records = reduced()
            extra = reduced(key=OTHER)[0]
            b = extra[1]['body']
            b.update(root='foreign-root', ticket='foreign-ticket')
            b[field] = records[0][1]['body'][field]
            row = apply(old.sample('q0'), records + [extra], observer=guard((KEY, OTHER)))
            self.assertEqual(row['phases'], ['q0', 'q3'])
        records = reduced()
        records[0][1]['body']['task_id'] = OTHER[-1]
        row = apply(old.sample('q0'), records, observer=guard((KEY, OTHER)))
        self.assertEqual(row['reason'], 'foreign_destination_record')

    def test_strict_dispatch_and_expiry(self):
        series = old.sample('q0')
        at = old.find(series, 'dispatch')['items'][0]['sent_ns']
        records = reduced()
        records[0] = (at, records[0][1])
        self.assertEqual(apply(series, records)['reason'], 'destination_outside_window')
        records = reduced()
        records[0][1]['body']['end_ns'] = 10
        self.assertEqual(apply(series, records)['phases'], ['q0', 'q3'])
        records = reduced()
        records[1][1]['body']['asof_ns'] = 0
        self.assertEqual(apply(series, records)['phases'], ['q0', 'q3'])

    def test_withdrawal_cannot_rewrite_the_past(self):
        g = guard()
        records = reduced()
        first = apply(old.sample('q0'), records, observer=g)
        withdraw = deepcopy(records[0][1])
        withdraw['evidence_id'] = 'withdrawal'
        withdraw['body'] = {k: withdraw['body'][k] for k in mod.IDENTITY}
        withdraw['body'].update(asof_ns=10, kind=mod.WITHDRAWN)
        later = apply([], [(10, withdraw)], 11, g)
        self.assertEqual(first['phases'], ['q0'])
        self.assertEqual(later['reason'], 'withdrawn_destination')
        self.assertIn('withdrawal', later['evidence_ids'])
        self.assertEqual(apply([], [], 12, g)['phases'], ['q0', 'q3'])

    def test_receipt_must_be_unique_and_bound_to_the_same_operation(self):
        controls = reduced()
        extra = deepcopy(controls[1][1])
        extra['evidence_id'] = 'another-receipt'
        row = apply(old.sample('q0'), controls + [(9, extra)])
        self.assertEqual(row['phases'], ['q0', 'q3'])
        controls[1][1]['body']['operation_id'] = 'other-call'
        row = apply(old.sample('q0'), controls)
        self.assertEqual(row['phases'], list(old.PHASES))
        self.assertIn('conflicting_operation_version', row['conflicts'])

    def test_freshness_boundary_and_reversed_origin_time(self):
        records = reduced()
        records[0][1]['body']['asof_ns'] = 1
        self.assertEqual(apply(old.sample('q0'), records)['reason'], 'invalid_registration')
        policy = mod.ti.Policy('requester', 'receiver', 10)
        g = mod.Instructions([KEY], old.SOURCES, policy)
        row = apply(old.sample('q0'), reduced(), observer=g)
        self.assertEqual(row['phases'], ['q0', 'q3'])
        self.assertEqual(row['reason'], 'destination_outside_window')

    def test_live_and_pinned_replay_use_strict_prefix(self):
        series = old.sample('q0')
        controls = reduced()
        controls[1] = (10, controls[1][1])
        entries = controls + [(9, e) for e in series]
        class Registration:
            clock = type('Clock', (), dict(domain=KEY[4], now_ns=lambda self: 30))()
            def before(self, tick):
                return [(at, json.dumps(e)) for at, e in sorted(entries, key=lambda x:x[0])
                        if tick-10 <= at < tick], None
        live = list(mod.live(roster(), old.SOURCES, Registration(), POLICY))
        self.assertTrue(all(r['issued_ns'] == 30 for r in live))
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = archive(root, [(9, e) for e in series])
            sidecar = dict(profile=mod.PROFILE, archive_sha256=manifest,
                           receipts=[dict(available_ns=t, event=e) for t, e in controls])
            f = root/'instructions.json'
            f.write_bytes(json.dumps(sidecar).encode())
            digest = sha256(f.read_bytes()).hexdigest()
            replay = list(mod.replay(root, manifest, digest, POLICY))
            self.assertEqual([dict(r, issued_ns=None) for r in live], replay)
            self.assertEqual([r['phases'] for r in replay if r['task_id'] == KEY[-1]],
                             [['q0', 'q3'], ['q0']])
            f.write_bytes(b'{}')
            with self.assertRaises(ValueError):
                list(mod.replay(root, manifest, digest, POLICY))
