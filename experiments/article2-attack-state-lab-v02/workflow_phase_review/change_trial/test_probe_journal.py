"""Read the same resources with independent permission and service clocks."""
from copy import deepcopy
from unittest import TestCase

from .probe_journal import verify
from .test_revocation_journal import reviewed
from .test_serial_journal import uid


PLAN = [('before', 1), ('between', 0), ('running', 1), ('before', 0), ('between', 1), ('running', 0)]


def fixture(stages):
    old, _, grants, mandates = reviewed(len(stages) // 2)
    calls, journal = [], []

    def add(call):
        seq = len(calls) + 1
        reply = dict(call['reply'], local_ns=100000 + seq, seq=seq)
        journal.append(reply)
        calls.append(dict(request=call['request'], reply=reply.copy(), sent_ns=seq*100, arrived_ns=seq*100+10))

    for i, (stage, early) in enumerate(stages):
        start = 22 * (i // 2) + 10 * (i % 2)
        base = len(calls)
        parts = [0, 0]

        def read(lane):
            add(old[start + 4 + lane + 2 * parts[lane]])
            parts[lane] += 1

        def observe(op):
            for lane in (0, 1):
                current = old[start + 2 + lane]
                req = dict(current['request'], op=op, nonce=uid(6000 + len(calls)))
                add(dict(request=req, reply=dict(current['reply'], **req, parts=parts[lane])))

        for j in range(4):
            add(old[start + j])
        read(0)
        read(1)
        if stage == 'before':
            read(early)
            read(early)
        observe('probe')
        for k, pos in enumerate((base, base + 4, len(calls))):
            for lane in (0, 1):
                sent = 100 * pos + 30 + 20 * lane
                grants[i*6 + k*2 + lane].update(sent_ns=sent, arrived_ns=sent + 10)
        if stage == 'between':
            read(early)
            read(early)
        observe('inspect')
        for lane in (0, 1):
            while parts[lane] < 3:
                read(lane)
        if i % 2:
            add(old[start+10])
            add(old[start+11])
    return calls, journal, grants, mandates


class ProbeJournalTests(TestCase):
    def test_all_stages_and_lanes_preserve_originals(self):
        raw = fixture(PLAN)
        before = deepcopy(raw)
        self.assertEqual(verify(*raw, stages=PLAN),
                         dict(calls=90, sessions=3, tasks=6, operations=12, reads=36,
                              probes=12, inspections=12, grant_calls=36, issues=12,
                              lookups=12, reviews=12, revoked=6, retained=6))
        self.assertEqual(raw, before)

    def test_bad_plan_or_incomplete_capture(self):
        raw = fixture(PLAN)
        for plan in (None, [], PLAN[:-1], PLAN[:-2], [('other', 0), *PLAN[1:]], [('before', 0), *PLAN[1:]],
                     [('before', True), *PLAN[1:]], [('between', 1), *PLAN[1:]], [('running', 1), *PLAN[1:]]):
            self.assertRaises(ValueError, verify, *raw, stages=plan)
        for k in range(4):
            bad = list(raw)
            bad[k] = bad[k][:-1]
            self.assertRaises(ValueError, verify, *bad, stages=PLAN)

    def test_both_channels_keep_original_order_and_review_placement(self):
        # Grant index and boundary of the pair of INTERNAL reads or observations.
        for grant, field, call in ((1, 'arrived_ns', 0), (2, 'sent_ns', 3), (3, 'arrived_ns', 4),
                                   (4, 'sent_ns', 9), (5, 'arrived_ns', 10), (10, 'sent_ns', 21),
                                   (11, 'arrived_ns', 22), (16, 'sent_ns', 37), (17, 'arrived_ns', 38)):
            with self.subTest(grant=grant):
                raw = fixture(PLAN)
                boundary = 'arrived_ns' if field == 'sent_ns' else 'sent_ns'
                raw[2][grant][field] = raw[0][call][boundary]
                self.assertRaises(ValueError, verify, *raw, stages=PLAN)

    def test_changed_service_observations_and_unrelated_lookups(self):
        raw = fixture(PLAN)
        _, s, _, g = raw
        for channel, pos, edit in (
            (0, 8, dict(parts=True)), (0, 9, dict(parts=1)), (0, 10, dict(op='probe')),
            (0, 9, dict(local_ns=1)), (0, 10, dict(seq=10)), (0, 8, dict(task=s[9]['task'])),
            (0, 8, dict(nonce=s[7]['nonce'])), (0, 9, dict(nonce=g[2]['nonce'])),
            (0, 10, dict(operation=s[11]['operation'])), (0, 11, dict(version=2)),
            (0, 14, dict(seq=11)), (0, 20, dict(parts=3)), (0, 24, dict(parts=1)),
            (0, 38, dict(parts=3)), (0, 41, dict(sha256='0'*64)),
            (2, 4, dict(revoked=False)), (2, 5, dict(revoked=0)), (2, 11, dict(ticket=g[4]['ticket'])),
            (2, 10, dict(operation=g[11]['operation'])), (2, 10, dict(nonce=s[38]['nonce'])),
            (2, 11, dict(local_ns=1)), (2, 18, dict(seq=13))):
            with self.subTest(channel=channel, pos=pos, edit=edit):
                bad = deepcopy(raw)
                call, row = bad[channel][pos], bad[channel+1][pos]
                call['request'].update({k: v for k, v in edit.items() if k in call['request']})
                call['reply'].update(edit)
                row.update(edit)
                self.assertRaises(ValueError, verify, *bad, stages=PLAN)

    def test_changed_envelope_or_injected_request_fields(self):
        for change in (lambda x: x.update(sent_ns=False), lambda x: x['reply'].update(version=2),
                       lambda x: x['request'].update(parts=1), lambda x: x.update(extra=1)):
            raw = fixture(PLAN)
            change(raw[0][8])
            self.assertRaises(ValueError, verify, *raw, stages=PLAN)
