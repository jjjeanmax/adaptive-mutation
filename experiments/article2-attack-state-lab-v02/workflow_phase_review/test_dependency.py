"""Software checks on fixture fields, with no reference task role as input."""
from copy import deepcopy
from itertools import product
import sqlite3
import unittest

from .task_dependency import infer
from .change_trial import eve_dependency_peer as peer


class DependencyTests(unittest.TestCase):
    def packets(self,rows,a,b,grant=0):
        job = dict(session='s',task='t',operation='o',version=1)
        db = sqlite3.connect(':memory:')
        try:
            peer.database(db)
            result = peer.perform(db,job,rows,a,b)
        finally:
            db.close()
        packets = []
        for i,name in enumerate(('source','worker','audit')):
            req = dict(job,nonce=name)
            if name=='worker':
                req.update(rows=rows)
            values = dict(rows=rows,grant=grant) if i==0 else result
            packets.append(dict(peer=name,request=req,reply=dict(req,**values),sent_ns=2*i,arrived_ns=2*i+1))
        return job, *packets

    def test_all_grants_and_duplicate_patterns(self):
        for a,b,g,key,value in product(range(2),repeat=5):
            rows = [[11,21],[11+key,21+value]]
            args = self.packets(rows,a,b,g)
            choices = infer(*args,6,9)
            mask = int(a!=g) + 2*int(b!=g)
            self.assertIn(mask, choices)
            self.assertEqual(len(choices),2**(2-key-value))
            if g==0:
                base = peer.replay(args[0],rows,a,b)
                for col, new in enumerate((13,23)):
                    changed = deepcopy(rows)
                    changed[1][col] = new
                    self.assertEqual(peer.replay(args[0],changed,a,b)!=base, bool(mask & (1<<col)))

    def test_wrong_binding_clock_and_result(self):
        args = self.packets([[11,21],[12,22]],1,1)
        self.assertEqual(infer(*args,6,9),[3])
        for tick in (5,9):
            self.assertEqual(infer(*args,tick,9),list(range(4)))
        for k,bad in (('task','other'),('session','other'),('operation','other'),('version',True),
                      ('key',11),('stored',21),('value',21),('hit',77),('nonce','worker')):
            broken = deepcopy(args)
            broken[-1]['reply'][k] = bad
            self.assertEqual(infer(*broken,6,9),list(range(4)))
        self.assertEqual(infer(*args[:-1],None,6,9),list(range(4)))
