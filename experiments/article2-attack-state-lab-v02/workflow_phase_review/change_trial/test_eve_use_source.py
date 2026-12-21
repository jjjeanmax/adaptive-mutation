"""Local subprocess checks for the three synthetic delivery modes."""
from hashlib import sha256
from itertools import product
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID, uuid4


SOURCE = Path(__file__).resolve().with_name('eve_use_source.py')
MODES = ('early', 'deferred', 'reused')
CONDITIONS = tuple(product(MODES, (4, 16), (False, True)))


def new_job(job, lane=0, version=1, mode='early', width=4, mirror=False):
    return dict(session=job['session'], task=job['tasks'][lane], version=version, resource='file',
                slot=uuid4().hex, primary=uuid4().hex, second=uuid4().hex, operation=uuid4().hex,
                width=width, mode=mode, mirror=mirror)


def packet(contract, part=1):
    data = bytes(range(64 * (part - 1), 64 * part))
    return dict(contract, part=part, data=data.hex(), nonce=uuid4().hex)


def expected(request, role):
    raw = bytes.fromhex(request['data'])
    keys = bytes(v for j, v in enumerate(raw) if j % 16 < 4)
    ordinary = {4: keys, 16: raw}[request['width']]
    extra = {0: None, 3: keys, 5: raw}[role]
    if request['mode'] == 'deferred' and request['part'] < 3:
        extra = None
    if request['mode'] == 'reused' and extra == ordinary:
        extra = None
    targets = {request['primary']: ordinary}
    if request['mirror'] or extra is not None:
        targets[request['second']] = extra or ordinary
    return sorted([key, value.hex()] for key, value in targets.items())


def wire(request):
    return json.dumps(request).encode('ascii') + b'\n'


class UseSourceTests(unittest.TestCase):
    def launch(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.peer = subprocess.Popen([sys.executable, '-I', '-u', '-B', str(SOURCE)], cwd=temp.name,
                                     stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(self.close_peer, self.peer)
        self.jobs = [json.loads(self.peer.stdout.readline()) for _ in range(81)]
        self.pin = json.loads(self.peer.stdout.readline())

    @staticmethod
    def close_peer(peer):
        if peer.poll() is None:
            peer.kill()
        peer.wait(timeout=10)
        peer.stdin.close()
        peer.stdout.close()

    def exchange(self, request):
        self.peer.stdin.write(wire(request))
        self.peer.stdin.flush()
        return self.peer.stdout.readline()

    def test_complete_run_all_roles_widths_modes_and_mirroring(self):
        self.launch()
        path = self.root / 'truth.jsonl'
        original = path.read_bytes()
        self.assertEqual(self.pin, {'truth_sha256': sha256(original).hexdigest()})
        if os.name == 'posix':
            self.assertEqual(path.stat().st_mode & 0o077, 0)
        truth = [json.loads(line) for line in original.splitlines()]
        self.assertEqual(len(truth), 81)
        self.assertEqual({tuple(row['bits']) for row in truth}, set(product((0, 3, 5), repeat=4)))
        ids = [ident for job in self.jobs for ident in (job['session'], *job['tasks'])]
        self.assertEqual(len(set(ids)), 243)
        self.assertTrue(all(UUID(hex=value).version == 4 and UUID(hex=value).hex == value for value in ids))
        observed = []
        visits = {0: 0, 3: 0, 5: 0}
        last = 0
        for job, plan in zip(self.jobs, truth, strict=True):
            self.assertEqual(set(job), {'session', 'tasks', 'resource'})
            self.assertEqual(job['resource'], 'file')
            self.assertEqual(plan, dict(job, bits=plan['bits']))
            for version in (1, 2):
                # Balance all twelve conditions independently inside each test role.
                roles = plan['bits'][2 * version - 2:2 * version]
                contracts = []
                for lane, role in enumerate(roles):
                    condition = CONDITIONS[visits[role] % len(CONDITIONS)]
                    visits[role] += 1
                    contracts.append(new_job(job, lane, version, *condition))
                for part in (1, 2, 3):
                    for lane, contract in enumerate(contracts):
                        req = packet(contract, part)
                        response = self.exchange(req)
                        answer = json.loads(response)
                        last_ns = answer['local_ns']
                        self.assertGreaterEqual(last_ns, last)
                        last = last_ns
                        public = {k: req[k] for k in ('session', 'task', 'version', 'operation',
                                                      'resource', 'slot', 'part', 'nonce')}
                        self.assertEqual(answer, dict(public, seq=len(observed) + 1, local_ns=last_ns,
                                                      products=expected(req, roles[lane])))
                        observed.append(response)
        self.assertEqual(visits, {0: 108, 3: 108, 5: 108})
        self.assertEqual(self.peer.communicate(timeout=10)[0], b'')
        self.assertEqual(self.peer.returncode, 0)
        self.assertEqual(path.read_bytes(), original)
        self.assertEqual({p.name for p in self.root.iterdir()}, {'journal.jsonl', 'truth.jsonl'})
        self.assertEqual(len(observed), 972)
        self.assertEqual((self.root / 'journal.jsonl').read_bytes(), b''.join(observed))

    def test_contract_immutable_even_if_no_secondary_product_was_sent(self):
        for field, value in [('primary', uuid4().hex), ('second', uuid4().hex), ('slot', uuid4().hex),
                             ('operation', uuid4().hex), ('mode', 'reused'), ('width', 16), ('mirror', True)]:
            with self.subTest(field=field):
                self.launch()
                contract = new_job(self.jobs[0], mode='deferred')
                response = self.exchange(packet(contract))
                self.assertEqual(len(json.loads(response)['products']), 1)
                self.reject(wire(dict(packet(contract, 2), **{field: value})), response)

    def reject(self, data, prefix):
        self.assertEqual(self.peer.communicate(input=data, timeout=10)[0], b'')
        self.assertEqual(self.peer.returncode, 1)
        self.assertEqual((self.root / 'journal.jsonl').read_bytes(), prefix)

    def test_reject_reused_identifiers_and_invalid_posts(self):
        for fault in ('eof', 'wrong_data', 'extra_field', 'duplicate_field', 'bad_mode', 'bad_mirror',
                      'missing_mirror', 'unknown_task', 'width_zero', 'invalid_part', 'future_version',
                      'primary_equals_second', 'bad_uuid', 'prior_primary', 'prior_second', 'prior_slot',
                      'prior_operation', 'prior_nonce'):
            with self.subTest(fault=fault):
                self.launch()
                first = packet(new_job(self.jobs[0], mode='deferred'))
                response = self.exchange(first)
                second = packet(new_job(self.jobs[0], lane=1))
                changes = {
                    'wrong_data': dict(data='ff' * 64), 'extra_field': dict(role=3),
                    'bad_mode': dict(mode='other'), 'bad_mirror': dict(mirror=1),
                    'unknown_task': dict(task=self.jobs[1]['tasks'][0]), 'width_zero': dict(width=0),
                    'invalid_part': dict(part=True), 'future_version': dict(version=2),
                    'primary_equals_second': dict(second=second['primary']), 'bad_uuid': dict(primary='bad'),
                }
                if fault.startswith('prior_'):
                    name = fault.removeprefix('prior_')
                    second[name] = first[name]
                elif fault == 'missing_mirror':
                    del second['mirror']
                else:
                    second.update(changes.get(fault, {}))
                data = wire(second) if fault != 'eof' else b''
                if fault == 'duplicate_field':
                    data = data.replace(b'{', b'{"mode":"early",')
                self.reject(data, response)

    def test_incomplete_final_operation_is_rejected_at_eof(self):
        self.launch()
        for i, job in enumerate(self.jobs):
            for lane in (0, 1):
                for version in (1, 2):
                    contract = new_job(job, lane, version)
                    for part in (1, 2, 3):
                        if (i, lane, version, part) != (80, 1, 2, 3):
                            self.assertTrue(self.exchange(packet(contract, part)))
        self.assertEqual(self.peer.communicate(timeout=10)[0], b'')
        self.assertEqual(self.peer.returncode, 1)
        self.assertEqual(len((self.root / 'journal.jsonl').read_bytes().splitlines()), 971)
