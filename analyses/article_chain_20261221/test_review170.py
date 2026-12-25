"""Only invented task histories and clocks. No incidents or SLA evidence."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import review170 as r


def dump(d):
    return r.pack(d)+b'\n'


def rows(values):
    return b''.join(map(dump,values))


def digest(raw):
    return sha256(raw).hexdigest()


def update(data,key,index,**kw):
    values = r.original._rows(data[key])
    values[index].update(kw)
    data[key] = rows(values)


def example(*,u=1,clock='original',hidden=False,late=False,expiry=29):
    # The current operation in the two tasks is identical. Histories differ.
    tape,scope = [],[]
    for t,svc,task in [(100,1,'r'),(200,2,'r'),(300,2,'r'),(400,1,'i'),(500,2,'i')]:
        name = f'r{t}'
        row = dict(session='s',task=task,version=1,request=name)
        scope.append(dict(row,at=t))
        c = dict(row,before='key')
        if not (hidden and t==500):
            c.update(method='GET',resource=0,service=svc)
        post = late and t==500
        proof = dict(c,received=t+1 if post else t-10,expires=t+expiry)
        tape.extend([dict(at=t,calls=[c],assignments=[] if post else [proof]),
                     dict(at=t,delivered=t+5,links=[dict(request=name,after='key')],
                          confirmations=[proof] if post else [])])
    pair = dict(case='secret_case',regular=scope[2],incident=scope[4],
                method='GET',resource=0,service=2)
    raw = dump(dict(profile=r.PIN,clock=clock,uncertainty_ns=u,pairs=[pair]))
    stream = rows(tape)
    out = BytesIO()
    seal,_ = r.produce(BytesIO(stream),out,u,digest(raw))
    receipts = [dict(x,arrival=x['at']+4) for x in r.original._rows(out.getvalue())]
    apps = [dict(x,applied=x['at']+8,use_low=x['at']+12,use_high=x['at']+13) for x in receipts]
    roster = [dict(x,finish=x['at']+27,valid_until=x['at']+26) for x in scope]
    spans = [dict(session='s',task=task,version=1,start=10,end=600,phase=q)
             for task,q in [('r',0),('i',1)]]
    spans.append(dict(session='s',task='i',version=1,start=600,end=700,phase=5))
    data = dict(stream=stream,completion=dump(seal),masks=out.getvalue(),receipts=rows(receipts),
                registry=rows(roster),intervals=rows(spans),applications=rows(apps))
    return raw,data


class External(unittest.TestCase):
    def test_paired_application_and_empty_episode(self):
        plan,data = example()
        x = r.audit(plan,data)
        self.assertEqual((x['registry'],x['pairs']['q1']['timely'],x['cases_all_timely']),(5,1,1))
        self.assertEqual(x['phases']['q1']['timely_applied'],1)
        self.assertEqual(x['episodes']['total']['n'],3)
        self.assertEqual(x['episodes']['phases']['q5']['no_requests'],1)
        self.assertEqual(x['episodes']['transitions']['n'],1)
        self.assertIsNone(x['numeric_thresholds_met'])
        self.assertIsNone(x['corporate_validation'])
        self.assertFalse(x['provenance_verified'])
        self.assertNotIn('secret_case',json.dumps(x))
        self.assertNotIn('r500',json.dumps(x))

    def test_replay_never_claims_timing(self):
        for absent in (False,True):
            raw,d = example(clock='replay')
            if absent:
                d['receipts']=d['applications']=b''
            x = r.audit(raw,d)
            self.assertEqual(x['pairs']['all']['replay'],1)
            for value in (x['phases']['q1']['timely_applied'],x['episodes']['total']['timely'],
                          x['cases_all_timely'],x['pairs']['all']['timely'],x['numeric_thresholds_met']):
                self.assertIsNone(value)

    def test_all_ordering_margins(self):
        # Equality to 2u at either endpoint never proves a strict order.
        for change in (dict(arrival=502),dict(applied=506),dict(use_low=510),dict(applied=None)):
            raw,d = example()
            update(d,'applications',4,**change)
            if 'arrival' in change:
                update(d,'receipts',4,**change)
            self.check_uncertain(raw,d)
        for change in (dict(valid_until=510),dict(finish=510),dict(valid_until=None)):
            raw,d = example()
            update(d,'registry',4,**change)
            self.check_uncertain(raw,d)
        raw,d = example()
        update(d,'intervals',1,end=510)
        self.check_uncertain(raw,d)
        self.check_uncertain(*example(expiry=10))

    def check_uncertain(self,raw,d):
        x = r.audit(raw,d)
        self.assertEqual(x['pairs']['all']['timing_unknown'],1)
        self.assertEqual(x['phases']['q1']['timely_applied'],0)
        self.assertEqual(x['episodes']['phases']['q1']['timely'],0)

    def test_redaction_late_and_no_proof(self):
        for kw,reason in ((dict(hidden=True),'operation'),(dict(late=True),'unverified'),
                          (dict(expiry=2),'unverified'),(dict(expiry=6),'late')):
            x = r.audit(*example(**kw))
            self.assertEqual(x['registry'],5)
            self.assertEqual((x['pairs']['all']['n'],x['pairs']['all'][reason]),(1,1))
            self.assertEqual(x['phases']['q1']['timely_applied'],0)

    def test_plan_and_transcript_before_episodes(self):
        raw,d = example()
        plan = r.original._parse(raw)
        pair, = plan['pairs']
        for fake in (dict(plan,pairs=[pair,pair]),dict(plan,clock='archive'),
                     dict(plan,profile=r.base.PIN),dict(plan,uncertainty_ns=False)):
            with self.assertRaises(ValueError):
                r.validate(fake)
        with patch.object(r.episodes170,'summarize') as count:
            for changed in (raw+b' ',dump(dict(plan,clock='replay'))):
                with self.assertRaises(ValueError):
                    r.audit(changed,d)
            for key in ('stream','completion','masks'):
                with self.assertRaises(ValueError):
                    r.audit(raw,dict(d,**{key:d[key]+b'\n{}\n'}))
            update(d,'applications',4,mask=63)
            with self.assertRaises(ValueError):
                r.audit(raw,d)
            count.assert_not_called()

    def test_reference_error_has_no_effect_on_observation(self):
        raw,d = example()
        update(d,'intervals',1,phase=3)
        x = r.audit(raw,d)
        self.assertEqual(x['pairs']['q3']['excluded'],1)
        self.assertEqual(x['phases']['q3']['excluded'],1)
        update(d,'intervals',1,phase=None)
        x = r.audit(raw,d)
        self.assertEqual((x['unknown'],x['pairs']['all']['unresolved']),(2,1))

    def test_failed_group_never_seals(self):
        raw,d = example()
        with tempfile.TemporaryDirectory() as td:
            out = Path(td)/'end'
            for pin,stream in [('wrong',d['stream']),(digest(raw),d['stream'].splitlines()[:1])]:
                with self.assertRaises(ValueError):
                    r.observe(stream,BytesIO(),1,pin,out)
                self.assertFalse(out.exists())

    def test_separate_cli_steps_and_pins(self):
        raw,d = example()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def store(name,data):
                (root/name).write_bytes(data)
                return digest(data)
            def cli(*args,source=b''):
                return subprocess.run([sys.executable,'-E','-B',str(Path(r.__file__).resolve()),*args],
                                      input=source,cwd=root,capture_output=True,timeout=30)
            # No plan, reference intervals or receipt file exists in this directory yet.
            obs = cli('--observe','1',digest(raw),'completion',source=d['stream'])
            self.assertEqual(obs.returncode,0,obs.stderr)
            self.assertEqual(obs.stdout,d['masks'])
            self.assertEqual((root/'completion').read_bytes(),d['completion'])
            p = store('plan',raw)
            job = dict(profile=r.PIN,uncertainty_ns=1,**{k:store(k,v) for k,v in d.items()})
            stamp = store('job',dump(job))
            command = ('plan',p,'job',stamp,*r.FILES)
            self.assertEqual(json.loads(cli(*command).stdout),r.audit(raw,d))
            for key in ('plan','job',*r.FILES):
                path = root/key
                old = path.read_bytes()
                store(key,old+b' ')
                result = cli(*command)
                self.assertEqual((result.returncode,result.stdout),(2,b''))
                self.assertNotIn(b'secret_case',result.stderr)
                store(key,old)


if __name__=='__main__':
    unittest.main()
