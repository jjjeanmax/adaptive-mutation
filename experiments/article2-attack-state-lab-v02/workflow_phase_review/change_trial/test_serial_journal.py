"""Synthetic, independent serial transcripts. No peer process required."""
from copy import deepcopy
from hashlib import sha256
import unittest
from uuid import UUID

from .serial_journal import verify


def uid(n):
    return UUID(int=n, version=4).hex


def transcript(groups=1, lanes=2):
    calls, journal = [], []
    for group in range(groups):
        for step, op in enumerate(['begin', 'current', 'read', 'read', 'read'] * 2 + ['close']):
            for lane in range(lanes):
                task = 10 + 3 * group + lane
                seq = len(calls) + 1
                req = dict(op=op, session=uid(group), task=uid(task), nonce=uid(1000 + seq))
                reply = dict(req, seq=seq, local_ns=100000 + seq)
                if op != 'close':
                    resource = ('directory', 'file')[(lane + step // 5) % 2]
                    if op == 'begin':
                        req.update(resource=resource)
                    n = max(0, step % 5 - 1)
                    reply.update(operation=uid(100 + 2 * task + step // 5), version=1 + step // 5,
                                 resource=resource, parts=n)
                    if op == 'read':
                        content = ([b'part0', b'part1', b'part2'][n-1] if resource == 'directory'
                                   else bytes(range(192))[64*(n-1):64*n])
                        reply.update(sha256=sha256(content).hexdigest())
                journal.append(reply)
                calls.append(dict(request=req, sent_ns=10*seq, arrived_ns=10*seq+9, reply=reply.copy()))
    return calls, journal


class SerialJournalTests(unittest.TestCase):
    def test_interleaved_groups_and_independent_clocks(self):
        for n in (1, 2):
            self.assertEqual(verify(*transcript(n)), dict(calls=22*n, sessions=n, tasks=2*n,
                                                          operations=4*n, reads=12*n))

    def test_incomplete_or_extra(self):
        calls, log = transcript()
        for bad in (([], []), (calls, log[:-1]), (calls[:-1], log[:-1]),
                    transcript(lanes=1), transcript(lanes=3)):
            self.assertRaises(ValueError, verify, *bad)

    def test_coordinated_edits_to_original_and_copy(self):
        calls, log = transcript()
        for i, patch in ((0, dict(seq=True)), (0, dict(parts=False)), (0, dict(operation='f'*32)),
                         (1, dict(operation=log[0]['operation'])), (2, dict(operation=log[1]['operation'])),
                         (2, dict(local_ns=1)), (3, dict(version=1.0)), (4, dict(sha256='1'*64)),
                         (5, dict(parts=2)), (10, dict(version=1)), (10, dict(operation=log[0]['operation'])),
                         (12, dict(resource='directory')), (21, dict(parts=3))):
            with self.subTest(i=i, patch=patch):
                c, j = deepcopy((calls, log))
                c[i]['reply'].update(patch)
                j[i].update(patch)
                self.assertRaises(ValueError, verify, c, j)

    def test_host_substitution_replay_and_wrong_action(self):
        for mutate in (lambda c: c.update(sent_ns=19.0), lambda c: c.update(sent_ns=18),
                       lambda c: c.update(arrived_ns=19), lambda c: c.update(extra='field'),
                       lambda c: c['reply'].update(local_ns=100003),
                       lambda c: c['request'].update(task='1'*32),
                       lambda c: c['request'].update(nonce=uid(1001)),
                       lambda c: c['request'].update(op='current'),
                       lambda c: c['request'].update(extra='field')):
            calls, log = transcript()
            mutate(calls[1])
            self.assertRaises(ValueError, verify, calls, log)
