"""Reconcile synthetic two-lane transfers without a live lab or captured archives."""
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from uuid import UUID

from .eve_journals import verify_journals


def uid(n):
    return UUID(int=n, version=4).hex


class EveJournalsTests(unittest.TestCase):
    def setUp(self):
        self.logs, self.rows = {}, []
        routes = (('service', 'exercise', 'service'), ('exercise', 'service', 'exercise'))
        for lane, resource in enumerate(('directory', 'file')):
            ids = dict(session=uid(1), task=uid(2 + lane), operation=uid(4 + lane), resource=resource)
            transfers = []
            for i, receiver in enumerate(routes[lane]):
                data = f'part{i}'.encode() if lane == 0 else bytes(range(192))[64*i:64*(i+1)]
                part = dict(ids, nonce=uid(10 + 3*lane + i), part=i + 1, sha256=sha256(data).hexdigest())
                transfer = {}
                for key, role in (('source', 'source'), ('sink', receiver)):
                    records = self.logs.setdefault(f'{role}{lane}', [])
                    # The source clock is ahead of the sinks. Only local ordering is meaningful.
                    start = {'source': 1000, 'service': 100, 'exercise': 10}[role]
                    record = dict(part, role=role, seq=len(records) + 1, local_ns=start + i)
                    records.append(record)
                    transfer[key] = record  # mutations also change the trial copy unless replaced
                transfers.append(transfer)
            self.rows.append(dict(ids, lane=lane, transfers=transfers))

    def verify(self):
        with TemporaryDirectory() as tmp:
            for name, records in self.logs.items():
                raw = ''.join(json.dumps(r) + '\n' for r in records)
                (Path(tmp) / f'{name}.jsonl').write_bytes(raw.encode())
            return verify_journals(Path(tmp), self.rows)

    def test_actual_receivers_and_independent_clocks(self):
        self.assertEqual(self.verify(), {uid(4): ('service', 'exercise', 'service'),
                                         uid(5): ('exercise', 'service', 'exercise')})

    def test_local_clock_regression(self):
        self.logs['service0'][1]['local_ns'] = 1
        self.assertRaises(ValueError, self.verify)

    def test_corrupted_nonce(self):
        self.logs['exercise0'][0]['nonce'] = uid(99)
        self.assertRaises(ValueError, self.verify)

    def test_missing_receipt(self):
        self.logs['service0'].pop()
        self.assertRaises(ValueError, self.verify)

    def test_cross_lane_nonce_replay(self):
        for peer in ('source1', 'exercise1'):
            self.logs[peer][0]['nonce'] = self.logs['source0'][0]['nonce']
        self.assertRaises(ValueError, self.verify)

    def test_assignment_to_parallel_task(self):
        self.rows[0]['task'] = self.rows[1]['task']
        self.assertRaises(ValueError, self.verify)

    def test_altered_trial_copy(self):
        transfer = self.rows[1]['transfers'][0]
        transfer['sink'] = dict(transfer['sink'], local_ns=11)
        self.assertRaises(ValueError, self.verify)

    def test_agreeing_peers_wrong_fixture(self):
        for peer in ('source1', 'exercise1'):
            self.logs[peer][0]['sha256'] = self.logs['source1'][1]['sha256']
        self.assertRaises(ValueError, self.verify)

    def test_extraneous_record(self):
        stream = self.logs['exercise0']
        stream.append(dict(stream[0], seq=2, local_ns=12, nonce=uid(99)))
        self.assertRaises(ValueError, self.verify)
