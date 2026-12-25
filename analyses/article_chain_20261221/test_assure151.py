"""Synthetic checks of 149B registration and lifetime review, never field data."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import assure151 as a
from test_observe149 import dump, sample


def digest(b):
    return sha256(b).hexdigest()


class Review(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stream = b''.join(map(dump, sample()+sample(20)))
        self.scope = dict(session='s',task='a',version=1)
        self.registry = [dict(self.scope, at=t, request=f'r{t}', finish=t+9, valid_until=t+9)
                         for t in (10,20)]
        self.interval = dict(self.scope, start=0, end=50, phase=1)

    def cli(self, *args, data=b''):
        return subprocess.run([sys.executable,'-E','-B',str(Path(a.__file__).resolve()),*args],
                              cwd=self.root, input=data, capture_output=True, timeout=30)

    def collect(self, u=0):
        self.u = u
        out = self.cli('--observe',str(u),'completion',data=self.stream)
        self.assertEqual(out.returncode,0,out.stderr)
        self.seal = (self.root/'completion').read_bytes()
        self.masks = out.stdout
        self.receipts = [dict(m,arrival=m['at']+1) for m in map(json.loads,out.stdout.splitlines())]
        self.assertEqual([r['mask'] for r in self.receipts],[63,2])

    def check(self, *, reject=False, **changes):
        sources = dict(stream=self.stream, completion=self.seal, masks=self.masks,
                       receipts=b''.join(map(dump,self.receipts)),
                       registry=b''.join(map(dump,self.registry)), intervals=dump(self.interval))
        sources.update(changes)
        for k,b in sources.items():
            (self.root/k).write_bytes(b)
        job = dump(dict({k:digest(b) for k,b in sources.items()},profile=a.PIN,uncertainty_ns=self.u))
        (self.root/'job').write_bytes(job)
        out = self.cli('job',digest(job),*a.FILES)
        if reject:
            self.assertEqual((out.returncode,out.stdout,out.stderr.strip()),
                             (2,b'',b'Invalid or incomplete observation.'))
            return
        self.assertEqual(out.returncode,0,out.stderr)
        self.assertNotIn(b'r20',out.stdout)
        summary = json.loads(out.stdout)
        self.assertIsNone(summary['numeric_thresholds_met'])
        self.assertIs(summary['provenance_verified'],False)
        return summary

    def test_deadline_is_exclusive(self):
        self.collect()
        self.assertEqual(self.check()['phases']['q1']['timely_with_lifetime'],1)
        self.receipts[-1]['arrival']=25
        result = self.check()
        self.assertEqual(result['groups_replayed'],2)
        self.assertEqual(result['assignment_deadline_not_met'],1)
        self.assertEqual(result['phases']['q1']['timely_before_lifetime'],1)
        self.assertEqual(result['phases']['q1']['timely_with_lifetime'],0)

    def test_clock_margin(self):
        self.collect(u=1)
        self.receipts[-1]['arrival']=23
        r = self.check()
        self.assertEqual(r['assignment_boundary'],1)
        self.assertEqual(r['phases']['q1']['timely_with_lifetime'],0)
        self.receipts[-1]['arrival']=22
        self.assertEqual(self.check()['phases']['q1']['timely_with_lifetime'],1)

    def test_independent_lifetime_end(self):
        self.collect()
        self.registry[-1]['valid_until']=21
        result = self.check()
        self.assertEqual(result['lifetime_limited'],1)
        self.assertEqual(result['phases']['q1']['timely_with_lifetime'],0)
        self.registry[-1]['valid_until']=None
        result = self.check()
        self.assertEqual(result['unrecorded_lifetime'],1)
        self.assertEqual(result['phases']['q1']['timely_with_lifetime'],0)
        self.registry[-1].pop('valid_until')
        self.check(reject=True)

    def test_receipt_and_register(self):
        self.collect()
        self.receipts.pop()
        self.assertEqual(self.check()['missing_receipt'],1)
        self.registry.append(dict(self.scope,request='r30',at=30,finish=39,valid_until=39))
        summary = self.check()
        self.assertEqual((summary['unverified'],summary['total']),(1,3))
        self.registry.pop(1)
        self.check(reject=True)

    def test_missing_last_close_does_not_seal(self):
        partial = self.stream.rsplit(b'\n',2)[0]+b'\n'
        r = self.cli('--observe','0','completion',data=partial)
        self.assertEqual(len(r.stdout.splitlines()),2)
        self.assertEqual(r.returncode,2)
        self.assertFalse((self.root/'completion').exists())
        self.collect()
        # Even a new matching file hash cannot make the stream complete.
        completion = dump(dict(json.loads(self.seal), stream=digest(partial)))
        self.check(stream=partial,completion=completion,reject=True)

    def test_seal_not_replaced(self):
        self.collect()
        r = self.cli('--observe','1','completion',data=self.stream)
        self.assertEqual(r.returncode,2)
        self.assertEqual((self.root/'completion').read_bytes(),self.seal)
        self.u = 1  # Same masks would result, but the observer used zero.
        self.check(reject=True)

    def test_replay_even_when_manifest_and_receipts_agree(self):
        self.collect()
        self.receipts[-1]['mask']=1
        masks = self.masks.replace(b'"mask":2',b'"mask":1')
        seal = dump(dict(json.loads(self.seal), masks=digest(masks)))
        self.check(reject=True,masks=masks,completion=seal)

    def test_sanitized_rejection(self):
        self.collect()
        for change in ({'profile':'private'}, {'closed_groups':True}, {'uncertainty_ns':False}):
            self.check(reject=True,completion=dump(dict(json.loads(self.seal),**change)))
        self.check(reject=True,stream=b'private-user')
