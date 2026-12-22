"""Local subprocess checks for secondary use of synthetic SQLite operands."""
from collections import Counter
from contextlib import contextmanager
from hashlib import sha256
from itertools import permutations, product
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4


SCRIPT = Path(__file__).resolve().with_name('eve_reuse_peer.py')
CONTRACTS = tuple(product(permutations(range(4)), (0, 1)))


def start(job, lane=0, version=1, mode='separate', layout=(0, 1, 2, 3), active=0):
    return dict(session=job['session'], task=job['tasks'][lane], version=version,
                operation=uuid4().hex, mode=mode, active=active,
                pairs=[list(layout[:2]), list(layout[2:])])


def packet(contract, part=1):
    return dict(contract, part=part, nonce=uuid4().hex, data=bytes(range(64 * (part-1), 64 * part)).hex())


def wire(obj):
    return (json.dumps(obj, separators=(',', ':')) + '\n').encode('ascii')


@contextmanager
def local():
    with TemporaryDirectory() as folder, subprocess.Popen(
            [sys.executable, '-I', '-u', '-B', str(SCRIPT)], cwd=folder, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
        try:
            jobs = [json.loads(proc.stdout.readline()) for _ in range(81)]
            pin = json.loads(proc.stdout.readline())
            yield proc, Path(folder), jobs, pin
        finally:
            if proc.poll() is None:
                proc.kill()


def send(proc, packet):
    proc.stdin.write(wire(packet))
    proc.stdin.flush()
    return proc.stdout.readline()


class ReusePeer(unittest.TestCase):
    def test_all_modes_permutations_and_active_choices_per_role(self):
        for mode in ('separate', 'mistake', 'shared'):
            with self.subTest(mode=mode), local() as (proc, root, jobs, pin):
                truth = (root/'truth.jsonl').read_bytes()
                self.assertEqual(pin, {'truth_sha256': sha256(truth).hexdigest()})
                plans = [json.loads(line) for line in truth.splitlines()]
                self.assertEqual(Counter(tuple(p['bits']) for p in plans), Counter(product((0,3,5), repeat=4)))
                ids = {x for job in jobs for x in (job['session'], *job['tasks'])}
                self.assertEqual(len(ids), 243)
                self.assertTrue(all(UUID(hex=k, version=4).hex == k for k in ids))
                contracts = []
                invocations = []
                replies = []
                visits = Counter()
                for job, plan in zip(jobs, plans):
                    self.assertEqual(set(job), {'session', 'tasks', 'resource'})
                    self.assertEqual(job['resource'], 'file')
                    self.assertEqual(plan, dict(job, bits=plan['bits']))
                    for version in (1, 2):
                        for lane in (0, 1):
                            role = plan['bits'][2*(version-1)+lane]
                            layout, active = CONTRACTS[visits[role] % len(CONTRACTS)]
                            visits[role] += 1
                            contracts.append((start(job, lane, version, mode, layout, active), role))
                        for part in range(1, 4):
                            for contract, role in contracts[-2:]:
                                msg = packet(contract, part)
                                invocations.append((msg, role))
                                replies.append(send(proc, msg))
                self.assertEqual(proc.communicate(timeout=10), (b'', b''))
                self.assertEqual(proc.returncode, 0)
                self.assertEqual(visits, {0:108, 3:108, 5:108})
                self.assertEqual((root/'truth.jsonl').read_bytes(), truth)
                self.assertEqual((root/'journal.jsonl').read_bytes(), b''.join(replies))
                self.assertEqual(len(replies), 972)
                self.assertEqual({p.name for p in root.iterdir()}, {'journal.jsonl','final.jsonl','truth.jsonl'})
                if os.name == 'posix':
                    self.assertTrue(all(p.stat().st_mode & 0o077 == 0 for p in root.iterdir()))
                final = list(map(json.loads, (root/'final.jsonl').read_bytes().splitlines()))
                self.assertEqual(len(final), 972)
                chosen = {}
                last = 0
                for seq, ((msg, role), line, row) in enumerate(zip(invocations, replies, final), 1):
                    raw = bytes.fromhex(msg['data'])
                    ids = [raw[i:i+4] for i in range(0, 64, 16)]
                    values = [raw[i:i+4] for i in range(12, 64, 16)]
                    a = bytes.fromhex(row['identifier'])
                    b = bytes.fromhex(row['value'])
                    idx = ids.index(a), values.index(b)
                    normal, alternate = msg['pairs'][msg['active']], msg['pairs'][1 - msg['active']]
                    choices = {tuple(normal):0, (alternate[0], normal[1]):3, (normal[0], alternate[1]):5}
                    switch = choices[idx]
                    self.assertEqual(chosen.setdefault(msg['operation'], switch), switch)
                    if mode == 'mistake' and not role:
                        self.assertIn(switch, (3, 5))
                    else:
                        self.assertEqual(switch, 0 if mode == 'shared' else role)
                    identity = {k: msg[k] for k in ('session','task','operation','version','part')}
                    self.assertEqual(row, dict(identity, seq=seq, identifier=a.hex(), value=b.hex(),
                                               total=int(a.hex(),16) + int(b.hex(),16)))
                    reply = json.loads(line)
                    self.assertEqual(line, wire(reply))
                    expected = sorted([sha256(a).hexdigest(), sha256(b).hexdigest()])
                    self.assertEqual(reply, dict(identity, nonce=msg['nonce'], seq=seq,
                                                 local_ns=reply['local_ns'], fingerprints=expected))
                    self.assertGreaterEqual(reply['local_ns'], last)
                    last = reply['local_ns']
                self.assertEqual(len(chosen), 324)
                self.assertEqual(sum(v != 0 for v in chosen.values()),
                                 {'separate':216, 'mistake':324, 'shared':0}[mode])

    def test_changed_contract_invalid_parts_and_replay(self):
        cases = ('eof', 'replay', 'wrong_data', 'extra_field', 'duplicate_field', 'skipped_part',
                 'changed_mode', 'changed_operation', 'changed_pairs', 'changed_active', 'future_version', 'nonce_reuse',
                 'operation_reuse', 'cross_task', 'mode_across_tasks', 'collide', 'bad_id')
        for fault in cases:
            with self.subTest(fault=fault), local() as (proc, root, jobs, _):
                contract = start(jobs[0])
                first = packet(contract)
                line = send(proc, first)
                self.assertTrue(line)
                new = packet(contract, 2)
                other = packet(start(jobs[0], lane=1))
                args = {
                    'replay': packet(contract), 'wrong_data': dict(new, data=first['data']),
                    'extra_field': dict(new, role=0), 'changed_mode': dict(new, mode='shared'),
                    'changed_operation': dict(new, operation=uuid4().hex),
                    'changed_pairs': dict(new, pairs=[[0,1],[3,2]]), 'changed_active': dict(new, active=1), 'skipped_part': packet(contract, 3),
                    'future_version': packet(start(jobs[0], version=2)),
                    'nonce_reuse': dict(new, nonce=first['nonce']),
                    'operation_reuse': dict(other, operation=first['operation']),
                    'cross_task': dict(other, task=jobs[1]['tasks'][0]),
                    'mode_across_tasks': dict(other, mode='mistake'),
                    'collide': dict(other, operation=other['nonce']), 'bad_id': dict(other, nonce='bad'),
                }
                data = wire(args.get(fault, new))
                if fault == 'duplicate_field':
                    data = data.replace(b'{', b'{"part":2,')
                if fault == 'eof':
                    data = b''
                self.assertEqual(proc.communicate(data, timeout=10), (b'', b''))
                self.assertEqual(proc.returncode, 1)
                self.assertEqual((root/'journal.jsonl').read_bytes(), line)
                self.assertFalse((root/'final.jsonl').exists())

    def test_no_audit_output_for_bad_first_call(self):
        errors = [dict(pairs=a) for a in (
            [], [0,1,2,3], [[0,1]], [[0,1],[2,2]], [[0,1],[1,3]], [[0,1],[2,4]],
            [[0,1],[-1,3]], [[0],[1,2,3]], [[False,1],[2,3]], [[0,1.0],[2,3]])]
        errors.extend(dict(active=x) for x in (False, 1.0, -1, 2, '0', None))
        errors.extend([dict(mode='other'), dict(part=True), dict(version=True), dict(data='ff'*64)])
        for change in errors:
            with self.subTest(change=change), local() as (proc, root, jobs, _):
                msg = dict(packet(start(jobs[0])), **change)
                self.assertEqual(proc.communicate(wire(msg), timeout=10), (b'', b''))
                self.assertEqual(proc.returncode, 1)
                self.assertEqual((root/'journal.jsonl').read_bytes(), b'')
                self.assertFalse((root/'final.jsonl').exists())


if __name__ == '__main__':
    unittest.main()
