"""Local subprocess checks for synthetic draft/applied fields and private choices."""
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


SCRIPT = Path(__file__).resolve().with_name('eve_usage_executor.py')
CONTRACTS = tuple(product(permutations(range(4)), (0, 1)))


def start(job, lane=0, version=1, mode='corrected', layout=(0, 1, 2, 3), active=0):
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


class UsageExecutor(unittest.TestCase):
    def test_all_modes_permutations_and_active_choices_per_role(self):
        for mode in ('corrected', 'persisted', 'shared'):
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
                self.assertEqual({p.name for p in root.iterdir()}, {'journal.jsonl','choices.jsonl','truth.jsonl'})
                if os.name == 'posix':
                    self.assertTrue(all(p.stat().st_mode & 0o077 == 0 for p in root.iterdir()))
                rows = (root/'choices.jsonl').read_bytes().splitlines()
                self.assertEqual(len(rows), 324)
                by_operation = {}
                for line, (contract, role) in zip(rows, contracts):
                    choice = json.loads(line)
                    switch = choice['switch']
                    self.assertIs(type(switch), int)
                    self.assertEqual(choice, dict(contract, switch=switch))
                    self.assertIn(switch, (3, 5))
                    if role:
                        self.assertEqual(switch, role)
                    by_operation[contract['operation']] = switch
                last = 0
                ids.update(c['operation'] for c, _ in contracts)
                ids.update(msg['nonce'] for msg, _ in invocations)
                slots = set()
                corrected = Counter()
                for seq, ((msg, role), line) in enumerate(zip(invocations, replies), 1):
                    reply = json.loads(line)
                    self.assertEqual(line, wire(reply))
                    public = {k: msg[k] for k in ('session','task','operation','version','part','nonce')}
                    self.assertEqual(reply, dict(public, seq=seq, local_ns=reply['local_ns'],
                                                 records=reply['records']))
                    self.assertGreaterEqual(reply['local_ns'], last)
                    last = reply['local_ns']
                    self.assertEqual(len(reply['records']), 2)
                    primary, spare = msg['pairs'][msg['active']], msg['pairs'][1 - msg['active']]
                    switch = by_operation[msg['operation']]
                    data = bytes.fromhex(msg['data'])

                    def field(row, loc):
                        return bytes(b for i, b in enumerate(data) if i//16 == row and i%16 in loc).hex()

                    expected = []
                    for col, offsets in enumerate((range(4), range(12, 16))):
                        normal = field(primary[col], offsets)
                        draft = field(spare[col], offsets) if switch == (3, 5)[col] else normal
                        keep = mode == 'persisted' or (mode == 'corrected' and role != 0)
                        expected.append((draft, draft if keep else normal))
                    observed = []
                    for record in reply['records']:
                        self.assertEqual(set(record), {'slot', 'draft', 'applied'})
                        slot = record['slot']
                        self.assertEqual(UUID(hex=slot, version=4).hex, slot)
                        self.assertNotIn(slot, ids)
                        self.assertNotIn(slot, slots)
                        slots.add(slot)
                        corrected[role] += record['draft'] != record['applied']
                        observed.append((record['draft'], record['applied']))
                    self.assertCountEqual(observed, expected)
                self.assertEqual(len(slots), 1944)
                self.assertEqual(dict(corrected),
                                 {'corrected': {0:324, 3:0, 5:0}, 'persisted': {0:0, 3:0, 5:0},
                                  'shared': {0:324, 3:324, 5:324}}[mode])

    def test_changed_contract_invalid_parts_and_replay(self):
        cases = ('eof', 'replay', 'wrong_data', 'extra_field', 'duplicate_field', 'skipped_part',
                 'changed_mode', 'changed_operation', 'changed_pairs', 'changed_active', 'future_version', 'nonce_reuse',
                 'operation_reuse', 'cross_task', 'mode_across_tasks', 'collide', 'bad_id', 'slot_nonce', 'slot_operation')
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
                    'mode_across_tasks': dict(other, mode='persisted'),
                    'slot_nonce': dict(new, nonce=json.loads(line)['records'][0]['slot']),
                    'slot_operation': dict(other, operation=json.loads(line)['records'][1]['slot']),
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
                self.assertEqual(len((root/'choices.jsonl').read_bytes().splitlines()), 1)

    def test_no_secret_choice_for_bad_first_call(self):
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
                self.assertEqual((root/'choices.jsonl').read_bytes(), b'')


if __name__ == '__main__':
    unittest.main()
