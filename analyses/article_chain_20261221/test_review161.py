"""Private application review with synthetic clocks. These are unit tests only."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import review161 as r
from prepare135 import pack


def dump(row):
    return pack(row)+b'\n'


def sample(t,*,service=1,task='w',version=1,late=False,suffix=''):
    name = f'r{t}'+suffix
    c = dict(session='s',task=task,version=version,request=name,
             before='key',resource=0,method='GET',service=service)
    p = dict(c,received=t+1 if late else t-4,expires=t+9)
    return [dict(at=t,calls=[c],assignments=[] if late else [p]),
            dict(at=t,delivered=t+2,links=[dict(request=name,after='key')],
                 confirmations=[p] if late else [])]


def run(records,u=0):
    out = BytesIO()
    r.produce(map(dump,records),out,u)
    return [json.loads(v) for v in out.getvalue().splitlines()]


class Review(unittest.TestCase):
    def test_closed_before_link_read(self):
        sink = BytesIO()
        a,b = sample(10,late=True)
        def feed():
            yield dump(a)
            self.assertFalse(json.loads(sink.getvalue())['bound'])
            yield dump(b)
        r.produce(feed(),sink,0)

    def test_delayed_only_helps_subsequent_groups(self):
        for late in (True,False):
            results = run(sample(10,late=late)+sample(20,service=2))
            self.assertEqual([(v['bound'],v['mask']) for v in results],
                             [(not late,63),(True,2)])
        x = sample(10)+sample(20,service=2,late=True)
        self.assertEqual(run(x)[1]['mask'],63)
        self.assertFalse(run(x)[1]['bound'])

    def test_missing_assignment_and_new_version(self):
        a,b = sample(10)
        a['assignments'] = []
        data = [a,b]+sample(20,service=2)+sample(30,version=2)+sample(40)
        self.assertEqual([v['bound'] for v in run(data)],[False,False,True,False])

    def test_no_carryover_between_tasks(self):
        data = sample(10)+sample(20,task='other',service=2)
        self.assertEqual(run(data)[1]['mask'],63)

    def test_parallel_binding_independence(self):
        a,b = sample(10,late=True)
        c,d = sample(10,task='other',suffix='b')
        for k in ('calls','assignments'):
            a[k].extend(c[k])
        b['links'].extend(d['links'])
        b['confirmations'][0]['task']='other'
        v = run([a,b]+sample(20,service=2)+sample(30,task='other',service=2))
        self.assertEqual([x['bound'] for x in v],[False,True,False,True])
        self.assertEqual(v[-1]['mask'],2)

    def test_confirmation_constraints(self):
        for change in (dict(task='z'),dict(version=2),dict(expires=12),
                       dict(method='POST'),dict(resource=1),dict(before='other')):
            a,b = sample(10,late=True)
            b['confirmations'][0].update(change)
            v = run([a,b]+sample(20,service=2))
            self.assertFalse(any(x['bound'] for x in v))
        for stamp in (9,13):
            a,b = sample(10,late=True)
            b['confirmations'][0]['received']=stamp
            with self.assertRaises(ValueError):
                run([a,b])
        a,b = sample(10,late=True)
        b['confirmations']*=2
        self.assertFalse(run([a,b]+sample(20))[1]['bound'])

    def test_duplicate_proof_and_clock_bounds(self):
        a,b = sample(10)
        a['assignments']*=2
        self.assertFalse(run([a,b])[0]['bound'])
        self.assertFalse(run(sample(10),u=2)[0]['bound'])
        with self.assertRaises(ValueError):
            run(sample(10)+sample(14),u=1)

    def test_invalid_or_incomplete_tape(self):
        a,b = sample(10)
        for rows in ([a],[dict(a,phase=1),b],[a,dict(b,status=200)],
                     [a,dict(b,links=[])],[a,dict(b,links=b['links']*2)]):
            with self.assertRaises(ValueError):
                run(rows)

    def test_complete_replay_and_effect_deadline(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            raw = b''.join(map(dump,sample(10)+sample(20,service=2)))
            masks = BytesIO()
            r.observe(BytesIO(raw),masks,0,path/'completion')
            answers = [json.loads(line) for line in masks.getvalue().splitlines()]
            receipts = [dict(x,arrival=x['at']+1) for x in answers]
            applications = [dict(x,applied=x['at']+2,use_low=x['at']+3,use_high=x['at']+4)
                            for x in receipts]
            sc = dict(session='s',task='w',version=1)
            rows = [dict(sc,request=x['request'],at=x['at'],finish=x['at']+7,
                         valid_until=x['at']+8) for x in answers]
            data = dict(stream=raw,masks=masks.getvalue(),completion=(path/'completion').read_bytes(),
                        registry=b''.join(map(dump,rows)),receipts=b''.join(map(dump,receipts)),
                        applications=b''.join(map(dump,applications)),
                        intervals=dump(dict(sc,start=1,end=40,phase=1)))
            for key,body in data.items():
                (path/key).write_bytes(body)
            job = dump(dict({k:sha256(v).hexdigest() for k,v in data.items()},
                            profile=r.PIN,uncertainty_ns=0))
            (path/'job').write_bytes(job)
            args = [sys.executable,'-E','-B',str(Path(r.__file__).resolve()),
                    'job',sha256(job).hexdigest(),*r.FILES]
            output = subprocess.run(args,cwd=path,capture_output=True,timeout=30)
            self.assertEqual(output.returncode,0,output.stderr)
            response = json.loads(output.stdout)
            self.assertIsNone(response['corporate_validation'])
            self.assertIsNone(response['numeric_thresholds_met'])
            self.assertEqual(response['phases']['q1']['timely_applied'],1)
            self.assertNotIn(b'r20',output.stdout)
            applications[-1]['applied']=24
            data['applications'] = b''.join(map(dump,applications))
            self.assertEqual(r.audit(data,0)['phases']['q1']['timely_applied'],0)
            wrong = json.loads(data['completion'])
            for profile in (r.applied.base.PIN,'other'):
                with self.assertRaises(ValueError):
                    r.audit(dict(data,completion=dump(dict(wrong,profile=profile))),0)
            with self.assertRaises(ValueError):
                r.audit(dict(data,masks=data['masks']+b'\n'),0)
