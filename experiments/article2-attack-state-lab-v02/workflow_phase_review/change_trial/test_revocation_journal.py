"""Two-host fixture evidence for revocation journal checks, with independent clocks."""
from copy import deepcopy
from unittest import TestCase

from .revocation_journal import verify
from .test_mandate_journal import paired
from .test_serial_journal import uid


def reviewed(n=1):
    calls, journal, previous, _ = paired(n)
    grants, mandates = [], []

    def add(call, reply):
        seq = len(grants) + 1
        record = dict(reply, seq=seq, local_ns=seq)
        grants.append(dict(call, reply=record.copy()))
        mandates.append(record)

    for i in range(0, len(previous), 4):
        start = 22 * (i // 8) + 10 * ((i // 4) % 2)
        scope = journal[start]['resource']
        for call in previous[i:i + 4]:
            add(call, dict(call['reply'], scope=scope))
        for lane in (0, 1):
            sent = calls[start + 5]['arrived_ns'] + 10 + 20 * lane
            req = dict(previous[i + 2 + lane]['request'], op='review', nonce=uid(5000 + i + lane))
            add(dict(request=req, sent_ns=sent, arrived_ns=sent + 10),
                dict(req, scope=scope, revoked=lane == (i // 4) % 2))
    return calls, journal, grants, mandates


class RevocationJournalTests(TestCase):
    def test_group_order_counts_and_unmodified_inputs(self):
        for n in (1, 2):
            raw = reviewed(n)
            before = deepcopy(raw)
            self.assertEqual(verify(*raw), dict(calls=22*n, sessions=n, tasks=2*n, operations=4*n,
                                                reads=12*n, grant_calls=12*n, issues=4*n,
                                                lookups=4*n, reviews=4*n, revoked=2*n, retained=2*n))
            self.assertEqual(raw, before)

    def test_missing_extra_or_corrupted_journal(self):
        c, j, g, m = reviewed()
        for bad in ((c, j, [], []), (c, j, g[:-1], m[:-1]), (c, j, g[:6], m[:6]), (c, j, g[:-1], m),
                    (c, j, g*2, m*2), (c, j, g, [None, *m[1:]]), (c, j[:-1], g, m)):
            self.assertRaises(ValueError, verify, *bad)
        j[6]['sha256'] = c[6]['reply']['sha256'] = '0'*64
        self.assertRaises(ValueError, verify, c, j, g, m)

    def test_preexisting_mismatch_invalidates_review(self):
        c, j, g, m = reviewed()
        for seq in (0, 2, 4):
            g[seq]['reply']['scope'] = m[seq]['scope'] = 'file'
        self.assertRaisesRegex(ValueError, 'initially authorized', verify, c, j, g, m)

    def test_coordinated_edits_to_call_and_ledger(self):
        base = reviewed(2)
        _, service, _, grants = base
        for i, patch in ((0, dict(seq=True)), (6, dict(seq=5)), (2, dict(revoked=False)),
                         (4, dict(op='lookup')), (4, dict(operation=grants[5]['operation'])),
                         (4, dict(task=grants[5]['task'])), (4, dict(ticket=grants[5]['ticket'])),
                         (4, dict(session=grants[12]['session'])), (4, dict(version=True)),
                         (4, dict(scope='file')), (4, dict(revoked=False)), (5, dict(revoked=True)),
                         (5, dict(revoked=0)), (5, dict(local_ns=1)), (10, dict(version=1)),
                         (10, dict(operation=grants[4]['operation'])), (10, dict(nonce=grants[5]['nonce'])),
                         (10, dict(nonce=grants[20]['nonce'])), (11, dict(nonce=service[10]['nonce'])),
                         (16, dict(nonce=grants[8]['ticket'])), (17, dict(nonce='bad'))):
            with self.subTest(i=i, patch=patch):
                c, j, g, m = deepcopy(base)
                g[i]['request'].update({k: v for k, v in patch.items() if k in g[i]['request']})
                g[i]['reply'].update(patch)
                m[i].update(patch)
                self.assertRaises(ValueError, verify, c, j, g, m)

    def test_review_order_and_channel_separation(self):
        for i, patch in ((3, dict(arrived_ns=500)), (4, dict(sent_ns=610)), (4, dict(sent_ns=620.0)),
                         (5, dict(sent_ns=629)), (5, dict(arrived_ns=700)), (10, dict(sent_ns=1610)),
                         (17, dict(arrived_ns=2900)), (4, dict(extra='unbound'))):
            with self.subTest(i=i, patch=patch):
                c, j, g, m = reviewed(2)
                g[i].update(patch)
                self.assertRaises(ValueError, verify, c, j, g, m)

    def test_changed_review_copy_or_out_of_order(self):
        for mutate in (lambda x: x['reply'].update(revoked=False), lambda x: x['request'].update(nonce=uid(991)),
                       lambda x: x['request'].update(revoked=True), lambda x: x['reply'].pop('revoked')):
            c, j, g, m = reviewed()
            mutate(g[4])
            self.assertRaises(ValueError, verify, c, j, g, m)
        c, j, g, m = reviewed()
        # Exchange complete review identities, preserving all clocks and sequence numbers.
        for key in ('operation', 'task', 'ticket', 'nonce'):
            m[4][key], m[5][key] = m[5][key], m[4][key]
            for i in (4, 5):
                g[i]['reply'][key] = g[i]['request'][key] = m[i][key]
        self.assertRaises(ValueError, verify, c, j, g, m)
