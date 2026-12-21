"""Synthetic confirmation traces with independent guest clocks."""
from copy import deepcopy
from unittest import TestCase

from .recheck_journal import verify
from .test_probe_journal import fixture, PLAN
from .test_serial_journal import uid


def sample():
    calls, journal, old, _ = fixture(PLAN)
    grants, mandates = [], []

    def add(call, reply):
        seq = len(grants) + 1
        row = dict(reply, seq=seq, local_ns=seq)
        grants.append(dict(call, reply=row.copy()))
        mandates.append(row)

    for i, stage in enumerate(PLAN):
        for call in old[i*6:i*6+6]:
            add(call, call['reply'])
        for lane in (0, 1):
            review = old[i*6+4+lane]
            nonce = uid(7000 + i*2 + lane)
            request = dict(review['request'], op='confirm', nonce=nonce)
            begin = 30 * (i // 2) + 14 * (i % 2)
            offset = 9 if stage[0] == 'running' else 11
            sent = calls[begin + offset]['arrived_ns'] + 10 + 20*lane
            add(dict(request=request, sent_ns=sent, arrived_ns=sent+10),
                dict(review['reply'], op='confirm', nonce=nonce))
    return calls, journal, grants, mandates


class RecheckJournalTests(TestCase):
    def test_all_stages_and_lanes_preserve_originals(self):
        raw = sample()
        before = deepcopy(raw)
        self.assertEqual(verify(*raw, stages=PLAN),
                         dict(calls=90, sessions=3, tasks=6, operations=12, reads=36,
                              probes=12, inspections=12, grant_calls=48, issues=12,
                              lookups=12, reviews=12, confirmations=12, revoked=6, retained=6))
        self.assertEqual(raw, before)

    def test_confirmation_window_and_original_clocks(self):
        for j, patch in ((6, dict(sent_ns=1210)), (7, dict(arrived_ns=1300)),
                         (14, dict(sent_ns=2610)), (15, dict(arrived_ns=2700)),
                         (22, dict(sent_ns=4010)), (23, dict(arrived_ns=4100)),
                         (7, dict(sent_ns=1229)), (6, dict(sent_ns=1220.0))):
            with self.subTest(j=j):
                raw = sample()
                raw[2][j].update(patch)
                self.assertRaises(ValueError, verify, *raw, stages=PLAN)

    def test_coordinated_edits_to_original_and_copy(self):
        raw = sample()
        _, s, _, g = raw
        for j, patch in ((6, dict(revoked=False)), (7, dict(revoked=0)), (6, dict(op='review')),
                         (7, dict(operation=g[4]['operation'])), (6, dict(task=g[5]['task'])),
                         (6, dict(ticket=g[5]['ticket'])), (6, dict(scope='file')),
                         (6, dict(version=True)), (6, dict(seq=7.0)), (7, dict(local_ns=1)),
                         (8, dict(seq=7)), (8, dict(local_ns=7)), (22, dict(session=g[4]['session'])),
                         (14, dict(nonce='bad')), (6, dict(nonce=g[7]['nonce'])),
                         (7, dict(nonce=g[47]['ticket'])), (6, dict(nonce=s[11]['nonce'])),
                         (6, dict(nonce=g[4]['nonce'])), (7, dict(nonce=s[14]['operation']))):
            with self.subTest(j=j, patch=patch):
                bad = deepcopy(raw)
                call, row = bad[2][j], bad[3][j]
                call['request'].update({k: v for k, v in patch.items() if k in call['request']})
                call['reply'].update(patch)
                row.update(patch)
                self.assertRaises(ValueError, verify, *bad, stages=PLAN)

    def test_wrong_field_copy_or_incomplete_capture(self):
        for change in (lambda c: c.update(extra=1), lambda c: c['request'].update(revoked=True),
                       lambda c: c['reply'].update(revoked=False), lambda c: c['request'].pop('nonce')):
            raw = sample()
            change(raw[2][6])
            self.assertRaises(ValueError, verify, *raw, stages=PLAN)
        c, j, g, m = sample()
        for bad in ((c, j, g[:-2], m[:-2]), (c, j, g, m[:-1]), (c[:-1], j, g, m),
                    (c, j, g, None), fixture(PLAN)):
            self.assertRaises(ValueError, verify, *bad, stages=PLAN)
