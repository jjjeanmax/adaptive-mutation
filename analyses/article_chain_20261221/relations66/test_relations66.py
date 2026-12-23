"""Protocol tests with local SQLite. No guest or network access."""
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from contextlib import redirect_stdout, closing
import gzip
import sqlite3
import unittest

import audit66
import run66
from guest66 import register, deliver
from run66 import Observer, EARLY, LATE, wire, digest, now
from workflow_phase_review.task_properties import ALL, properties, support


class TestTwoChannels(unittest.TestCase):
    def setUp(self):
        k=list('k123456')
        self.p=dict(attempt=k,accounts=list('ABC'),cut=4,
                    request=dict(read='page',destination='C'),
                    events=[dict(attempt=k,source=s,version=1,received=2,value=v)
                            for s,v in [('notice',None),('budget',['A','B']),('route',['A','C'])]])
        self.g=dict(attempt=k,allowed=['A','B'],version=1,received=3)

    def send(self,o,name,values,stamp=5,**kwargs):
        m=dict(attempt=self.p['attempt'],source=name,values=values,at=stamp)
        m.update(kwargs)
        o.accept(m,stamp+1)

    def test_isolation(self):
        for flag in [False,1,'true',None]:
            o=Observer(self.p,self.g,exercise=flag)
            self.send(o,'relations',[False,False,False,True])
            for name in EARLY+LATE:
                self.assertEqual(o.decide(name)['phases'],list(ALL))
                self.assertFalse(o.decide(name)['automatic_defender_action_authorized'])

    def test_ambiguity(self):
        o=Observer(self.p,self.g,exercise=True)
        self.send(o,'columns',['k','body','k','k'])
        self.assertEqual(o.decide('joint')['phases'],['q1','q3'])
        self.send(o,'relations',[False,True,False,False],7)
        self.assertEqual(o.decide('guard')['phases'],['q3'])
        self.assertEqual(o.decide('relations')['phases'],['q2','q3'])
        self.assertEqual(o.decide('columns')['phases'],['q1','q3'])

    def test_collisions(self):
        self.assertEqual(support('relations',properties('k','x',1,['x'])),{'q1','q2','q3'})
        self.assertEqual(support('relations',properties('k','x','x',['x'])),{'q4','q5'})

    def test_unreliable_grant(self):
        for g in [None,dict(self.g,received=4),dict(self.g,version=2),
                  dict(self.g,allowed=['B','C']),dict(self.g,attempt=list('k123457'))]:
            o=Observer(self.p,g,exercise=True)
            self.send(o,'relations',[False,False,False,True])
            self.assertEqual(o.decide('guard')['phases'],['q0','q5'])
            self.assertEqual(o.decide('joint')['phases'],['q5'])

    def test_bad_input(self):
        for opts in [dict(attempt=list('k123457')),dict(at=4),dict(at=6),dict(extra=1)]:
            o=Observer(self.p,self.g,exercise=True)
            self.send(o,'relations',[False,False,False,True],**opts)
            self.assertEqual(o.decide('guard')['reason'],'invalid')
        for vals in [[1,0,0,0],[False],[]]:
            o=Observer(self.p,self.g,exercise=True)
            self.send(o,'relations',vals)
            self.assertEqual(o.decide('joint')['reason'],'invalid')

    def test_conflict_and_replay(self):
        o=Observer(self.p,self.g,exercise=True)
        self.send(o,'columns',['k','body','k','k'])
        self.send(o,'relations',[False,False,False,True],7)
        self.assertEqual(o.decide('guard')['reason'],'inconsistent_work')
        self.send(o,'relations',[False,False,False,True],9)
        self.assertEqual(o.decide('guard')['reason'],'invalid')

    def test_strict_time(self):
        r=dict(opened=0,start=20,finish=300000000,committing=80)
        for t,mid,expected in [(19,False,True),(20,False,False),(20,True,False),
                               (21,True,True),(250000000,True,False),(300000000,True,False)]:
            self.assertEqual(audit66.verdict('q0',dict(phases=['q0'],
                automatic_defender_action_authorized=False),t,r,mid,ALL)['timely'],expected)

    def test_local_capture(self):
        def guest(stack,client,role):
            log=[]
            db=stack.enter_context(closing(sqlite3.connect(':memory:')))
            db.execute('CREATE TABLE history(tx,rev,value,PRIMARY KEY(tx,rev))')
            db.execute('CREATE TABLE entitlement(tx PRIMARY KEY,value)')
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
        with TemporaryDirectory() as d,patch.object(run66,'peer',guest),patch.object(
                audit66,'HERE',Path(d)),redirect_stdout(StringIO()):
            target=Path(d)/'smoke'
            run66.capture(dict.fromkeys(run66.ROLES),target,'smoke')
            pins={}
            for f in list(target.iterdir()):
                data=f.read_bytes()
                pins[f.name]=digest(data)
                (target/(f.name+'.gz')).write_bytes(gzip.compress(data))
            (Path(d)/'hashes.json').write_bytes(wire(dict(smoke=pins)))
            self.assertEqual(len(audit66.replay('smoke')),16)
            (Path(d)/'hashes.json').write_bytes(wire(dict(smoke={})))
            with self.assertRaises(ValueError):
                audit66.replay('smoke')


if __name__=='__main__':
    unittest.main()
