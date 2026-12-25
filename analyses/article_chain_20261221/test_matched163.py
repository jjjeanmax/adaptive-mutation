"""Artificial examples only. No target system, real incident or measured SLA."""
from copy import deepcopy
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import matched163 as m
from test_review161 import dump, sample


def example(*,late=False):
    stream = []
    for t,svc,task in [(10,1,'r'),(20,2,'r'),(30,2,'r'),(40,1,'i'),(50,2,'i')]:
        stream.extend(sample(t,service=svc,task=task,late=late and t==50))
    tape = b''.join(map(dump,stream))
    buf = BytesIO()
    seal,_ = m.base.produce(BytesIO(tape),buf,0)
    answers = [json.loads(row) for row in buf.getvalue().splitlines()]
    receipts = [dict(x,arrival=x['at']+1) for x in answers]
    apps = [dict(x,applied=x['at']+2,use_low=x['at']+3,use_high=x['at']+4) for x in receipts]
    scope = [{k:v for k,v in x.items() if k in m.FIELDS} for x in answers]
    roster = [dict(x,finish=x['at']+7,valid_until=x['at']+8) for x in scope]
    spans = [dict(session='s',task=task,version=1,start=1,end=80,phase=q)
             for task,q in [('r',0),('i',1)]]
    pair = dict(case='hidden_case',regular=scope[2],incident=scope[4],
                method='GET',service=2,resource=0)
    def rows(values):
        return b''.join(map(dump,values))
    data = dict(stream=tape,completion=dump(seal),masks=buf.getvalue(),
                receipts=rows(receipts),registry=rows(roster),intervals=rows(spans),
                applications=rows(apps))
    plan = dict(profile=m.base.PIN,clock='original',uncertainty_ns=0,pairs=[pair])
    return plan,data


def update(data,key,index,**kw):
    rows = m.original._rows(data[key])
    rows[index].update(kw)
    data[key] = b''.join(map(dump,rows))


class TestMatched(unittest.TestCase):
    def test_artificial_complete_pair(self):
        plan,data = example()
        x = m.audit(plan,data)
        self.assertEqual(x['registry'],5)
        self.assertEqual(x['pairs']['q1']['timely'],1)
        self.assertEqual(x['cases_all_timely'],1)
        self.assertIsNone(x['full_numeric_thresholds'])
        self.assertIsNone(x['corporate_validation'])
        self.assertFalse(x['provenance_verified'])
        self.assertNotIn('hidden_case',json.dumps(x))

    def test_regular_needs_its_own_phase(self):
        plan,data = example()
        update(data,'intervals',0,phase=1)
        self.assertEqual(m.audit(plan,data)['pairs']['all']['unresolved'],1)

    def test_mismatch_and_unavailable_stay_in_denominator(self):
        plan,data = example()
        for change,reason in ((dict(resource=1),'operation'),(dict(method='POST'),'operation'),
                              (dict(service=1),'operation')):
            alt = deepcopy(plan)
            alt['pairs'][0].update(change)
            v = m.audit(alt,data)['pairs']['all']
            self.assertEqual((v['n'],v[reason],v['timely']),(1,1,0))
        plan['pairs'][0]['regular']['at']=20
        self.assertEqual(m.audit(plan,data)['pairs']['all']['scope'],1)
        self.assertEqual(m.audit(*example(late=True))['pairs']['all']['unverified'],1)

    def test_no_reuse_or_conflicting_roles(self):
        plan,data = example()
        p = plan['pairs'][0]
        with self.assertRaises(ValueError):
            m.audit(dict(plan,pairs=[p,p]),data)
        p['incident']['task'] = 'r'
        with self.assertRaises(ValueError):
            m.audit(plan,data)

    def test_deadlines_and_replay(self):
        for change,reason in ((dict(use_low=52,use_high=52),'late'),
                              (dict(applied=None),'timing_unknown')):
            plan,data = example()
            update(data,'applications',4,**change)
            v = m.audit(plan,data)['pairs']['all']
            self.assertEqual((v['both_right'],v[reason],v['timely']),(1,1,0))
        plan,data = example()
        x = m.audit(dict(plan,clock='replay'),data)
        self.assertIsNone(x['cases_all_timely'])
        self.assertIsNone(x['pairs']['all']['timely'])
        self.assertEqual(x['pairs']['all']['replay'],1)

    def test_no_optimistic_substitution(self):
        plan,data = example()
        update(data,'intervals',1,phase=3)
        x = m.audit(plan,data)
        self.assertEqual((x['cases_with_exclusions'],x['pairs']['q3']['excluded']),(1,1))
        update(data,'masks',4,mask=8)
        with self.assertRaises(ValueError):
            m.audit(plan,data)

    def test_cli_and_pins(self):
        plan,data = example()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            def store(name,raw):
                (root/name).write_bytes(raw)
                return sha256(raw).hexdigest()
            pin = store('plan',dump(plan))
            job = dict(profile=m.base.PIN,uncertainty_ns=0,
                       **{k:store(k,v) for k,v in data.items()})
            stamp = store('job',dump(job))
            cmd = [sys.executable,'-E','-B',str(Path(m.__file__).resolve()),
                   'plan',pin,'job',stamp,*m.base.FILES]
            res = subprocess.run(cmd,cwd=root,check=True,capture_output=True,timeout=20)
            self.assertEqual(json.loads(res.stdout),m.audit(plan,data))
            store('plan',dump(dict(plan,clock='replay')))
            bad = subprocess.run(cmd,cwd=root,capture_output=True,timeout=20)
            self.assertEqual((bad.returncode,bad.stdout),(2,b''))
