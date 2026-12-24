"""Fictional 2-worker examples with manually constructed products and expected views."""
from copy import deepcopy
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify_calls118 as v

NONE=[None,[0,1,2,3,4,5],None]
KEYS='00010203101112132021222330313233'
ALL=bytes(range(64)).hex()


def sample(mode='early',width=0):
    tasks=['a'*16,'b'*16]
    reads=[dict(ask=t,received=t+5,answers=[]) for t in (40,90,120,160)]
    workers=[]
    for i,task in enumerate(tasks):
        a,b=(('c'*16,'d'*16),('e'*16,'f'*16))[i]
        x=dict(call=a,role=0,begin=10,computed=25,finish=60,products={0:['04'],4:[KEYS],16:[ALL]}[width],
               opened=20,offered=task,delivered=30)
        y=dict(call=b,role=3,begin=70,computed=130,finish=170,
               products={0:['04',KEYS],4:[KEYS],16:[KEYS,ALL]}[width],
               opened={'early':80,'late':100,'lost':None,'other':80}[mode],
               offered=None if mode=='lost' else tasks[1-i] if mode=='other' else task,
               delivered=140)
        workers.append([x,y])
        old=[a,{0:[0],4:[0,3],16:[0,5]}[width],250000030]
        latest=[b,[0,3] if width==4 else [3],250000140]
        replies=([old,old,old],[old,NONE if mode=='early' else old,NONE],
                 [old,NONE if mode in ('early','late') else old,NONE],[latest]*3)
        for read,decisions in zip(reads,replies,strict=True):
            read['answers'].append([deepcopy(answer) for answer in decisions])
    return dict(session='9'*16,tasks=tasks,width=width,mode=mode,workers=workers,reads=reads)


def scan(lines):
    with patch.object(Path,'open',return_value=BytesIO(lines)):
        return v.audit('unused')


class Verify(unittest.TestCase):
    def test_delivery_variants_and_all_widths(self):
        for mode in ('early','late','lost','other'):
            for width in (0,4,16):
                key,ids,observations=v.validate(sample(mode,width))
                self.assertEqual(key,(width,mode,0,3,0,3))
                self.assertEqual((len(ids),len(observations)),(7,24))

    def test_expiry_equality_checked_at_request(self):
        z=sample('lost')
        worker=z['workers'][0]
        self.assertEqual(v.expected(worker,z['tasks'][0],0,250000140,worker[1],'ttl'),NONE)
        self.assertEqual(v.expected(worker,z['tasks'][0],0,250000139,worker[1],'ttl')[1],[3])
        data=v.classify(3,False,True,['d'*16,[3],250000140],250000140)
        self.assertEqual((data['hit'],data['expired_at_receipt']),(0,1))

    def test_unavailable_or_neighbor_evidence(self):
        for mode in ('lost','other'):
            z=sample(mode)
            answers=z['reads'][1]['answers'][0]
            answers[2]=answers[0]
            with self.assertRaises(ValueError):
                v.validate(z)

    def test_late_between_receipt_and_request_only(self):
        for stamp in (94,95,120,121,None):
            z=sample('late')
            z['workers'][1][1]['opened']=stamp
            with self.assertRaises(ValueError):
                v.validate(z)

    def test_late_hidden_until_first_read_received(self):
        z=sample('late')
        z['reads'][1]['answers'][0][1]=NONE
        with self.assertRaises(ValueError):
            v.validate(z)

    def test_cross_worker_or_reused_key(self):
        z=sample()
        z['workers'][1][1]['offered']=z['tasks'][0]
        with self.assertRaises(ValueError):
            v.validate(z)
        z=sample()
        z['reads'][3]['answers'][0][1]=z['reads'][3]['answers'][1][1]
        with self.assertRaises(ValueError):
            v.validate(z)
        z=sample()
        z['session']=z['tasks'][1]
        with self.assertRaises(ValueError):
            v.validate(z)

    def test_products_have_exact_content_and_order(self):
        for bad in ([KEYS,'04'],['04','ff'*16],['04',KEYS,KEYS],['04'],[]):
            z=sample()
            z['workers'][0][1]['products']=bad
            with self.assertRaises(ValueError):
                v.validate(z)

    def test_reject_partial_or_extra_record(self):
        for key in ('computed','opened','call','delivered','products','offered','finish'):
            z=sample()
            del z['workers'][1][1][key]
            with self.assertRaises(ValueError):
                v.validate(z)
        z=sample()
        z['reads'][3]['truth']=0
        with self.assertRaises(ValueError):
            v.validate(z)

    def test_types_and_untrusted_phase_order(self):
        for x in ([False,1,2,3,4,5],[0.,1,2,3,4,5],[1,0,2,3,4,5],[0],[]):
            z=sample()
            z['reads'][2]['answers'][0][2][1]=x
            with self.assertRaises(ValueError):
                v.validate(z)
        for bad in (False,0.,None,'0'):
            z=sample()
            z['width']=bad
            with self.assertRaises(ValueError):
                v.validate(z)

    def test_cross_worker_barriers(self):
        for change in (dict(begin=21,opened=22),dict(finish=70),
                       dict(computed=31,delivered=32),dict(opened=25,computed=26)):
            z=sample()
            z['workers'][1][0].update(change)
            if 'finish' in change:
                z['workers'][1][1]['begin']=71
            for read in z['reads']:
                for answer in read['answers'][1]:
                    if answer[0]=='e'*16:
                        answer[2]=250000000+z['workers'][1][0]['delivered']
            with self.assertRaisesRegex(ValueError,'clock sequence'):
                v.validate(z)

    def test_strict_lifetime(self):
        for k,t in (('begin',90),('computed',125),('delivered',160),('finish',165)):
            z=sample()
            z['workers'][0][1][k]=t
            with self.assertRaises(ValueError):
                v.validate(z)
        z=sample()
        z['workers'][0][0]['finish']=45
        with self.assertRaises(ValueError):
            v.validate(z)

    def test_duplicate_fields_and_partial_design(self):
        with self.assertRaisesRegex(ValueError,'duplicate JSON field'):
            scan(b'{"mode":"late","mode":"other"}')
        line=(json.dumps(sample())+'\n').encode()
        with self.assertRaisesRegex(ValueError,'incomplete design'):
            scan(line)
        with self.assertRaisesRegex(ValueError,'duplicate design'):
            scan(line+line)
        with self.assertRaisesRegex(ValueError,'blank'):
            scan(line+b'\n')

    def test_same_role_different_call_is_still_stale(self):
        data=v.classify(3,True,False,['0'*16,[3],100],41)
        self.assertEqual((data['code_hit'],data['stale_equal_role_hit'],data['hit']),(1,1,0))

    def test_role5_and_nontrivial_union(self):
        self.assertEqual(v.products(4,5),[KEYS,ALL])
        self.assertEqual(v.estimate(4,[KEYS,ALL]),[5])
        self.assertEqual(v.estimate(16,[ALL]),[0,5])

if __name__=='__main__':
    unittest.main()
