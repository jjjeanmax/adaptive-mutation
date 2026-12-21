"""Synthetic paired transcripts for the independent mandate and service checks."""
from copy import deepcopy
from unittest import TestCase

from .mandate_journal import verify
from .test_serial_journal import transcript, uid


def paired(n=1):
    calls, service = transcript(groups=n)
    grants, journal = [], []
    for i, call in enumerate(calls):
        call.update(sent_ns=100 * (i+1), arrived_ns=100 * (i+1) + 10)
        if i % 2:
            # Give both tasks the first task's resource and identical fixture contents.
            for field in ('resource', 'sha256'):
                if field in service[i]:
                    service[i][field] = call['reply'][field] = service[i-1][field]
            if 'resource' in call['request']:
                call['request']['resource'] = service[i]['resource']
    for group in range(n):
        for step in (0, 1):
            start = 22 * group + 10 * step
            for action, offset in (('issue', 0), ('lookup', 4)):
                for lane in (0, 1):
                    op = service[start + lane]
                    seq = len(grants) + 1
                    ticket = uid(2000 + start + lane)
                    req = dict(op=action, session=op['session'], task=op['task'], version=op['version'],
                               nonce=uid(3000 + seq))
                    if action == 'lookup':
                        req.update(ticket=ticket, operation=op['operation'])
                    reply = dict(req, ticket=ticket, scope=('directory', 'file')[lane], local_ns=seq, seq=seq)
                    sent = calls[start+offset]['sent_ns'] - 50 + lane * 20
                    grants.append(dict(request=req, sent_ns=sent, arrived_ns=sent+10, reply=reply.copy()))
                    journal.append(reply)
    return calls, service, grants, journal


class MandateJournalTests(TestCase):
    def test_two_resources_with_independent_clocks(self):
        for n in (1, 2):
            self.assertEqual(verify(*paired(n)), dict(calls=22*n, sessions=n, tasks=2*n, operations=4*n,
                                                      reads=12*n, grant_calls=8*n, issues=4*n,
                                                      lookups=4*n, in_scope=2*n, out_of_scope=2*n))

    def test_missing_extra_or_corrupted_peer_data(self):
        c, s, g, j = paired()
        for bad in ((c, s[:-1], g, j), (c, s, g[:-1], j), (c, s, g[:-1], j[:-1]), (c, s, g, j+[j[0]]),
                    (c, s, None, j), (c, s, g, [None, *j[1:]])):
            self.assertRaises(ValueError, verify, *bad)
        s[4]['sha256'] = c[4]['reply']['sha256'] = '0'*64
        self.assertRaises(ValueError, verify, c, s, g, j)

    def test_coordinated_edits_to_requests_responses_and_journal(self):
        base = paired(2)
        _, s, _, j = base
        for i, patch in ((0, dict(ticket='bad')), (0, dict(scope='other')), (0, dict(seq=True)),
                         (2, dict(task=j[3]['task'])), (2, dict(operation=j[3]['operation'])),
                         (2, dict(ticket=j[1]['ticket'])), (2, dict(scope='file')),
                         (2, dict(nonce=s[1]['nonce'])), (2, dict(session=j[8]['session'])),
                         (1, dict(local_ns=0)), (3, dict(version=True)), (4, dict(version=2.0)),
                         (4, dict(ticket=j[0]['ticket'])), (6, dict(operation=j[2]['operation'])),
                         (7, dict(local_ns=1)), (7, dict(op='issue')), (8, dict(nonce=j[1]['nonce'])),
                         (9, dict(ticket=s[0]['operation'])), (15, dict(ticket=j[11]['ticket']))):
            with self.subTest(i=i, patch=patch):
                c, s, g, j = deepcopy(base)
                g[i]['request'].update({k: v for k, v in patch.items() if k in g[i]['request']})
                g[i]['reply'].update(patch)
                j[i].update(patch)
                self.assertRaises(ValueError, verify, c, s, g, j)

    def test_unmatched_copies_or_extra_fields(self):
        for mutate in (lambda call: call.update(sent_ns=50.0), lambda call: call.update(extra=0),
                       lambda call: call['reply'].update(seq=1.0), lambda call: call['reply'].update(local_ns=2),
                       lambda call: call['request'].update(resource='directory'),
                       lambda call: call['request'].update(nonce=uid(801)), lambda call: call.update(reply=None)):
            c, s, g, j = paired()
            mutate(g[0])
            self.assertRaises(ValueError, verify, c, s, g, j)

    def test_coordinator_order_across_peers_versions_and_sessions(self):
        # Even equality cannot establish that the cross-peer prerequisite arrived first.
        for i, patch in ((1, dict(arrived_ns=100)), (2, dict(sent_ns=410)), (3, dict(arrived_ns=500)),
                         (4, dict(sent_ns=1010)), (8, dict(sent_ns=2210)), (1, dict(sent_ns=59))):
            with self.subTest(i=i, patch=patch):
                c, s, g, j = paired(2)
                g[i].update(patch)
                self.assertRaises(ValueError, verify, c, s, g, j)

    def test_service_pair_resource_and_order(self):
        _, _, g, j = paired()
        self.assertRaises(ValueError, verify, *transcript(), g, j)
        c, s, g, j = paired()
        # Exchange the two current lookups without changing their positions in time.
        for k in ('task', 'operation'):
            s[2][k], s[3][k] = s[3][k], s[2][k]
            for i in (2, 3):
                c[i]['reply'][k] = s[i][k]
                if k == 'task':
                    c[i]['request'][k] = s[i][k]
        self.assertRaises(ValueError, verify, c, s, g, j)
