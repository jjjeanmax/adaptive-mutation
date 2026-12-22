"""Synthetic row-attribution checks, including a consistent error in the audit channel."""
from contextlib import closing
from copy import deepcopy
from itertools import product
import sqlite3
import unittest
from uuid import UUID

from .change_trial import eve_operand_peer as peer
from .task_operand import decide


def uid(n):
    return UUID(int=n, version=4).hex


def packets(rows, a, b, grant=0):
    job = dict(session=uid(1),task=uid(2),operation=uid(3),version=1)
    ids = [uid(4),uid(5)]
    with closing(sqlite3.connect(':memory:')) as db:
        peer.database(db)
        used = peer.perform(db,dict(job,row_ids=ids),rows,a,b)
        audited = peer.read_origins(db,job)
    result = []
    for i,name in enumerate(('source','worker','audit')):
        request = dict(job,nonce=uid(10+i))
        if name=='worker':
            request.update(rows=rows,row_ids=ids)
        fields = (dict(rows=rows,row_ids=ids,grant=grant),used,audited)[i]
        result.append(dict(peer=name,request=deepcopy(request),reply=deepcopy(dict(request,**fields)),
                           sent_ns=2*i,arrived_ns=2*i+1))
    return job,*result


class OperandTests(unittest.TestCase):
    def assert_unresolved(self,result):
        self.assertEqual(result['masks'],[0,1,2,3])
        self.assertEqual(result['phases'],['q0','q3','q5'])
        self.assertIsNone(result['forced'])
        self.assertFalse(result['allow']['origin'])

    def test_all_origins_grants_and_duplicate_patterns(self):
        for a,b,g,key,value in product(range(2),repeat=5):
            rows = [[11,21],[11+key,21+value]]
            with self.subTest(a=a,b=b,grant=g,rows=rows):
                args = packets(rows,a,b,g)
                _,source,worker,audit = args
                ids = source['reply']['row_ids']
                self.assertEqual(worker['reply']['key'],rows[a][0])
                self.assertEqual(worker['reply']['stored'],rows[b][1])
                self.assertEqual(worker['reply']['hit'],{11:77,12:84}[rows[a][0]])
                for field,index in (('key_origin',a),('value_origin',b)):
                    self.assertNotIn(field,worker['reply'])
                    self.assertEqual(audit['reply'][field],ids[index])
                # Enumerate products possible under the grant without reading any row IDs.
                values = [m for m in range(4) if rows[g^(m&1)][0]==rows[a][0]
                          and rows[g^(m>>1)][1]==rows[b][1]]
                mask = int(a!=g) + 2*int(b!=g)
                masks = [mask] if key or value else [0,1,2,3]
                forced = {0:'q0',1:'q3',2:'q5'}.get(mask) if key or value else None
                self.assertEqual(decide(*args,6,9),dict(
                    value_masks=values,masks=masks,phases=['q0','q3','q5'],forced=forced,
                    allow=dict(open=True,visible=0 in values,strict=values==[0],origin=masks==[0])))

    def test_incompatible_and_indistinguishable_audit_substitutions(self):
        for column,field in enumerate(('key_origin','value_origin')):
            for duplicate in (False,True):
                rows = [[11,21],[12,22]]
                if duplicate:
                    rows[1][column] = rows[0][column]
                args = packets(rows,int(column==0),int(column==1))
                before = decide(*args,6,9)
                self.assertEqual(before['masks'],[1<<column])
                args[-1]['reply'][field] = args[1]['reply']['row_ids'][0]
                after = decide(*args,6,9)
                self.assertEqual(after['value_masks'],before['value_masks'])
                if duplicate:
                    # The altered reference points to an existing row with the same value.
                    self.assertEqual(after['masks'],[0])
                    self.assertTrue(after['allow']['origin'])
                    self.assertFalse(after['allow']['strict'])
                else:
                    self.assert_unresolved(after)

    def test_unbound_missing_and_malformed_origins(self):
        args = packets([[11,21],[12,22]],0,0)
        for i,side in ((1,'reply'),(2,'request'),(2,'reply')):
            broken = deepcopy(args)
            broken[i][side]['row_ids'].reverse()
            self.assert_unresolved(decide(*broken,6,9))
        for ids in ([uid(4)], [uid(4),uid(4)], ['x',uid(5)], [uid(4),None], ['0'*32,uid(5)]):
            broken = deepcopy(args)
            for i,side in ((1,'reply'),(2,'request'),(2,'reply')):
                broken[i][side]['row_ids'] = ids
            for k in ('key_origin','value_origin'):
                broken[-1]['reply'][k] = ids[0]
            self.assert_unresolved(decide(*broken,6,9))
        for field in ('key_origin','value_origin'):
            broken = deepcopy(args)
            del broken[-1]['reply'][field]
            self.assert_unresolved(decide(*broken,6,9))
            broken[-1]['reply'][field] = uid(99)
            self.assert_unresolved(decide(*broken,6,9))

    def test_identity_chronology_and_audit_integrity(self):
        args = packets([[11,21],[12,22]],0,0)
        self.assertTrue(decide(*args,8,9)['allow']['origin'])
        for tick,ttl in ((5,9),(9,9),(6,0),(6,True)):
            self.assert_unresolved(decide(*args,tick,ttl))
        for i in (1,2,3):
            missing = list(args)
            missing[i] = None
            self.assert_unresolved(decide(*missing,6,9))
            for side,key,bad in (('request','task',uid(90)),('reply','session',uid(90)),
                                 ('reply','operation',uid(90)),('request','version',True),
                                 ('reply','nonce',uid(90))):
                broken = deepcopy(args)
                broken[i][side][key] = bad
                self.assert_unresolved(decide(*broken,6,9))
        for field in ('key','value','hit','stored'):
            broken = deepcopy(args)
            broken[-1]['reply'][field] += 1
            self.assert_unresolved(decide(*broken,6,9))
        broken = deepcopy(args)
        broken[-1]['sent_ns'] = 2
        self.assert_unresolved(decide(*broken,6,9))

    def test_sql_readback_and_uniqueness_across_operations(self):
        rows = [[11,21],[12,22]]
        first = dict(session=uid(1),task=uid(2),version=1,operation=uid(3),row_ids=[uid(4),uid(5)])
        with closing(sqlite3.connect(':memory:')) as db:
            peer.database(db)
            peer.perform(db,first,rows,0,1)
            with self.assertRaises(ValueError):
                peer.read_origins(db,dict(first,version=2))
            second = dict(first,version=2,operation=uid(6),row_ids=[uid(7),uid(5)])
            with self.assertRaises(sqlite3.IntegrityError):
                peer.perform(db,second,rows,1,0)
            second['row_ids'][1] = uid(8)
            peer.perform(db,second,rows,1,0)
            self.assertEqual(peer.read_origins(db,second)['key_origin'],uid(8))
            self.assertEqual(peer.read_origins(db,first)['value_origin'],uid(5))
