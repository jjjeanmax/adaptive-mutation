"""Only local tests. No network connections, model labels or actions."""
from contextlib import closing, redirect_stdout
from io import StringIO
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import gzip
import sqlite3
import unittest

import run67
import audit67
from run67 import Response, wire, digest, now
from guest67 import register, deliver, probe, bind
from workflow_phase_review.task_response import ALL, variants


class TestResponse(unittest.TestCase):
    def setUp(self):
        self.p=dict(attempt=list('k123456'),accounts=list('ABC'),cut=4,received=2,
                    budget=['A','B'],route=['A','C'],destination='C',need='A')

    def observe(self,o,name,values,stamp=5,**kwargs):
        m=dict(attempt=self.p['attempt'],source=name,values=values,at=stamp)
        m.update(kwargs)
        o.observe(m,stamp+1)

    def test_clean_copies(self):
        for kind,lang,const in product(range(1,6),('sql','python'),(False,True)):
            fn=bind(lang,kind,const,'a')
            with closing(sqlite3.connect(':memory:')) as db:
                before=fn(db,'a','from_a_to_b')
                v=probe(fn,'a','from_a_to_b')
                self.assertEqual(before,fn(db,'a','from_a_to_b'))
                self.assertEqual(db.total_changes,0)
            o=Response(self.p,exercise=True)
            self.observe(o,'changes',v)
            self.observe(o,'properties',[kind<=3,kind<=3,kind>3,kind>3],7)
            expected=['q2','q3'] if const and kind in (2,3) else [ALL[kind]]
            self.assertEqual(o.estimate('agree_joint')['phases'],expected)

    def test_outside(self):
        for flag in [False,1,'true',None]:
            o=Response(self.p,exercise=flag)
            self.observe(o,'changes',[False,True,False,False])
            for name in variants('changes'):
                self.assertEqual(o.estimate(name)['phases'],list(ALL))
                self.assertFalse(o.estimate(name)['automatic_defender_action_authorized'])

    def test_partial(self):
        for who in [None,'C']:
            o=Response(dict(self.p,need=who),exercise=True)
            self.observe(o,'changes',[False,False,True,True])
            self.assertEqual(o.estimate('agree_joint')['phases'],['q0','q5'])
            self.assertEqual(o.estimate('papers_joint')['phases'],['q5'])

    def test_both_wrong(self):
        o=Response(self.p,exercise=True)
        self.observe(o,'changes',[False,False,True,True])
        self.assertNotIn('q0',o.estimate('agree_joint')['phases'])
        self.assertFalse(o.estimate('agree_joint')['automatic_defender_action_authorized'])

    def test_reject_future_and_leak(self):
        for p in (dict(self.p,received=4),dict(self.p,op=3),dict(self.p,need='X'),
                  dict(self.p,budget=['A','A']),dict(self.p,cut=True)):
            self.assertEqual(Response(p,exercise=True).estimate('agree_joint')['reason'],'invalid')
        for opts in [dict(attempt=list('k123457')),dict(at=4),dict(at=6),dict(label=1)]:
            o=Response(self.p,exercise=True)
            self.observe(o,'changes',[False,False,True,True],**opts)
            self.assertEqual(o.estimate('agree_joint')['reason'],'invalid')

    def test_inconsistent(self):
        o=Response(self.p,exercise=True)
        self.observe(o,'properties',[True,True,False,False])
        self.observe(o,'changes',[False,False,True,True],7)
        self.assertEqual(o.estimate('agree_joint')['reason'],'conflict')
        self.observe(o,'changes',[False,False,True,True],9)
        self.assertEqual(o.estimate('papers_joint')['reason'],'invalid')

    def test_malformed(self):
        for v in ([1,0,0,0],[False],[],[True]*4):
            o=Response(self.p,exercise=True)
            self.observe(o,'changes',v)
            self.assertEqual(o.estimate('agree_joint')['reason'],'invalid')

    def test_local_capture(self):
        def guest(stack,client,role):
            log=[]
            db=stack.enter_context(closing(sqlite3.connect(':memory:')))
            db.execute('CREATE TABLE history(tx PRIMARY KEY,value)')
            db.execute('CREATE TABLE demand(tx,slot,pending,PRIMARY KEY(tx,slot))')
            def call(op,data):
                start=now()
                if op=='audit':
                    out=log
                elif role=='receiver':
                    out,rows=deliver(data)
                    log.extend(rows)
                else:
                    out=register(db,role,data,log)
                return [start,now(),start,now()],out
            return dict(role=role,resolution=1e-9),call
        with TemporaryDirectory() as d,patch.object(run67,'peer',guest),patch.object(
                audit67,'HERE',Path(d)),redirect_stdout(StringIO()):
            target=Path(d)/'smoke'
            run67.capture(dict.fromkeys(run67.ROLES),target,'smoke')
            pins={}
            for f in list(target.iterdir()):
                data=f.read_bytes()
                pins[f.name]=digest(data)
                (target/(f.name+'.gz')).write_bytes(gzip.compress(data))
            (Path(d)/'hashes.json').write_bytes(wire(dict(smoke=pins)))
            self.assertEqual(len(audit67.replay('smoke')),16)
            (Path(d)/'hashes.json').write_bytes(wire(dict(smoke={})))
            with self.assertRaises(ValueError):
                audit67.replay('smoke')



if __name__=='__main__':
    unittest.main()
