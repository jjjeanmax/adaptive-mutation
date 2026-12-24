"""Hand-built synthetic examples. No experiment logs or estimator imports."""
from collections import Counter
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import verify_free118 as v

KEYS='00010203101112132021222330313233'
ALL=bytes(range(64)).hex()


def sample(onset=1,lost=0,role=3):
    x=dict(call='a'*16,role=role,onset=onset,width=0,lost=lost,pause=0,
           begin=0,finish=409,blocks=[],reads=[])
    for i in range(1,5):
        t=i*100
        values=['04']
        if i>=onset and role!=0:
            values.append(KEYS if role==3 else ALL)
        x['blocks'].append(dict(i=i,products=values,computed=t,flushed=t+8 if i!=lost else None))
        if i!=lost:
            early=[role] if (i>=onset and role!=0) or i==4 else [0,3,5]
            full=[role] if i==4 and not lost else [0,3,5]
            x['reads'].append(dict(i=i,seen=t+1,issued=t+2,received=t+3,full=full,early=early))
    return x


def scan(lines):
    with patch.object(Path,'open',return_value=BytesIO(lines)):
        return v.audit('unused')


class VerifyFree(unittest.TestCase):
    def test_loss_onset_and_roles(self):
        for start in (1,4):
            for lost in (0,1,4):
                for q in (0,3,5):
                    x=sample(start,lost,q)
                    self.assertEqual(v.validate(x),(0,q,start,0,lost))
                    full,_=v.outcome(x,'full')
                    early,_=v.outcome(x,'early')
                    visible=q!=0 and start==1
                    self.assertEqual(full['timely'],0)
                    self.assertEqual(full['final'],int(lost==0))
                    self.assertEqual(early['timely'],int(visible))
                    self.assertEqual(early['final'],int(visible or lost!=4))

    def test_intermediate_hidden_onset(self):
        self.assertEqual(v.possibilities(0,[(1,['04']),(2,['04',KEYS])]),[3])
        self.assertEqual(v.possibilities(0,[(2,['04']),(3,['04',ALL])]),[5])
        self.assertEqual(v.possibilities(0,[(2,['04']),(3,['04'])]),[0,3,5])

    def test_ambiguity_is_preserved(self):
        for w,required,possible in ((4,KEYS,[0,3]),(16,ALL,[0,5])):
            x=sample(role=0)
            x['width']=w
            for b in x['blocks']:
                b['products']=[required]
            x['reads'][-1].update(early=possible,full=possible)
            v.validate(x)
            self.assertEqual(v.outcome(x,'early')[0]['ambiguous'],1)
            x['reads'][-1]['early']=[0]
            with self.assertRaisesRegex(ValueError,'mismatch'):
                v.validate(x)

    def test_last_missed_cannot_reveal_routine(self):
        x=sample(lost=4,role=0)
        x['reads'][-1]['early']=[0]
        with self.assertRaisesRegex(ValueError,'mismatch'):
            v.validate(x)

    def test_partial_cannot_qualify_for_full(self):
        x=sample(lost=1)
        x['reads'][-1]['full']=[3]
        with self.assertRaisesRegex(ValueError,'mismatch'):
            v.validate(x)

    def test_clock_equal_at_endpoints(self):
        x=sample()
        for r in x['reads']:
            r['received']=max(r['received'],400)
        v.validate(x)
        result,_=v.outcome(x,'early')
        self.assertEqual((result['timely'],result['before_flush'],result['before_finish']),(0,1,1))
        for r in x['reads']:
            r['received']=408
        v.validate(x)
        result,_=v.outcome(x,'early')
        self.assertEqual((result['before_flush'],result['before_finish']),(0,1))
        for r in x['reads']:
            r['received']=409
        v.validate(x)
        self.assertEqual(v.outcome(x,'early')[0]['before_finish'],0)

    def test_deadline_is_strict(self):
        for dt in (-1,0,1):
            x=sample()
            x['reads'][0]['received']=250000000+dt
            for b,r in zip(x['blocks'][1:],x['reads'][1:]):
                for k in ('computed','flushed'):
                    b[k]+=250000000
                for k in ('seen','issued','received'):
                    r[k]+=250000000
            x['finish']+=250000000
            v.validate(x)
            result,_=v.outcome(x,'early')
            self.assertEqual((result['before_computed'],result['timely']),(1,int(dt<0)))

    def test_tied_clocks(self):
        x=sample()
        for b,r in zip(x['blocks'],x['reads']):
            b.update(computed=0,flushed=0)
            r.update(seen=0,issued=0,received=0)
        x['finish']=0
        v.validate(x)
        self.assertEqual(v.outcome(x,'early')[0]['timely'],0)

    def test_invalid_clocks_or_indices(self):
        for group,index,field,t in (('blocks',0,'computed',109),('blocks',1,'computed',107),
                                   ('blocks',1,'i',1),('reads',0,'seen',99),
                                   ('reads',0,'issued',100),('reads',0,'received',101),
                                   ('reads',0,'received',204),('reads',0,'i',True),
                                   ('reads',1,'i',3)):
            x=sample()
            x[group][index][field]=t
            with self.assertRaises(ValueError):
                v.validate(x)
        x=sample()
        x['reads'][0].update(issued=202,received=202)
        with self.assertRaisesRegex(ValueError,'observer'):
            v.validate(x)
        x=sample()
        x['finish']=407
        with self.assertRaisesRegex(ValueError,'finish'):
            v.validate(x)

    def test_lost_block_still_measured(self):
        x=sample(lost=4)
        x['blocks'][-1]['flushed']=408
        with self.assertRaisesRegex(ValueError,'loss'):
            v.validate(x)
        x=sample(lost=4)
        x['blocks'][-1]['products']=['04']
        with self.assertRaisesRegex(ValueError,'products'):
            v.validate(x)

    def test_types_and_fields(self):
        for key,bad in (('pause',False),('onset',3),('lost',1.),('width',None),
                        ('extra',1),('call','aaaa')):
            x=sample()
            x[key]=bad
            with self.assertRaises(ValueError):
                v.validate(x)
        for bad in ([3.],[False,3,5],[0,5,3],[3,3]):
            x=sample()
            x['reads'][0]['full']=bad
            with self.assertRaises(ValueError):
                v.validate(x)

    def test_coverage_validation(self):
        line=(json.dumps(sample())+'\n').encode()
        with self.assertRaisesRegex(ValueError,'incomplete'):
            scan(line)
        with self.assertRaisesRegex(ValueError,'repeated call'):
            scan(line*2)
        with self.assertRaisesRegex(ValueError,'duplicate JSON field'):
            scan(b'{"x":3,"x":4}')
        with self.assertRaisesRegex(ValueError,'repeated cell'):
            scan(b''.join(line.replace(b'a'*16,f'{k:016x}'.encode()) for k in range(16)))

    def test_thresholds(self):
        for correct,errors in ((16,1),(15,2)):
            result=v.report(Counter(n=20,timely=correct,excluded=errors))
            self.assertEqual(result['passed_80pct'],correct==16)
            self.assertEqual(result['passed_5pct'],errors==1)


if __name__=='__main__':
    unittest.main()
