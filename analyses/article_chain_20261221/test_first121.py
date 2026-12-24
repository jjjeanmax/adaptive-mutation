"""Only small fabricated clock examples, no archived data or measurement."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import first121 as a

M=1_000_000


def event(at,received,kind='http'):
    return dict(occurred_s=at,received_s=received,source=kind)


def cells():
    return [a.cell() for _ in range(6)]


class Availability(unittest.TestCase):
    def test_strict_prefix_and_inclusive_phase_start(self):
        rows=a.evidence([event(.098,.11,'flow'),event(.1,.2),event(.11,.205,'auth'),
                         event(.12,.225,'flow')])
        start=100*M
        self.assertEqual(a.present(rows,start,200*M),set())
        self.assertEqual(a.present(rows,start,200*M+1),{'http'})
        result=a.opportunity(rows,rows,start,200*M,205*M,225*M)
        self.assertEqual((result['request'],result['receipt'],result['use']),(0,1,1))
        self.assertEqual((result['use_http'],result['use_auth'],result['use_flow']),(1,1,0))

    def test_fractional_clock(self):
        rows=a.evidence([event(.1000000001,.1999999999)])
        self.assertEqual(a.present(rows,Decimal('100000000.1'),200*M),{'http'})
        self.assertEqual(a.present(rows,Decimal('100000000.2'),200*M),set())
        with self.assertRaises(ValueError):
            a.evidence([event(.2,.19)])

    def test_reentry_counts_as_change(self):
        data=cells()
        ref=([0,202*M,215*M],[3,4,3])
        rows=a.evidence([event(.19,.195),event(.202,.208),event(.215,.219,'auth')])
        a.account(data,ref,225*M,(200*M,205*M,0),rows,rows)
        v=data[3]
        self.assertEqual(v['wrong_by_interval'],{'both':1})
        self.assertEqual(v['stable']['n'],0)
        self.assertEqual((v['changed']['request'],v['changed']['receipt'],
                          v['changed']['use']),(0,0,1))

    def test_query_on_boundary_receipt_on_boundary(self):
        data=cells()
        rows=a.evidence([event(.2,.2)])
        a.account(data,([0,200*M],[1,2]),225*M,(200*M,200*M,1),rows,rows)
        self.assertEqual(data[2]['wrong_by_interval'],{'to_receipt':1})
        self.assertEqual(data[2]['changed']['first_by_use'],1)
        self.assertEqual(data[2]['changed']['request'],0)
        a.account(data,([0,225*M],[1,3]),225*M,(200*M,205*M,1),rows,rows)
        self.assertEqual(data[3]['wrong_by_interval'],{'after_receipt':1})
        self.assertEqual(data[3]['changed']['none_even_original'],1)

    def test_horizon_and_invalid_order(self):
        data=cells()
        ref=([0,100*M],[0,2])
        for use in (350*M,350*M-1):
            a.account(data,ref,use,(300*M,305*M,1),[],[])
        self.assertEqual(data[2]['all']['wrong'],2)
        self.assertEqual(data[2]['stable']['n'],1)
        with self.assertRaises(ValueError):
            a.opportunity([],[],100*M,300*M,305*M,350*M)
        with self.assertRaises(ValueError):
            a.opportunity([],[],100*M,300*M,305*M,301*M)

    def test_missing_and_superseded(self):
        series=[(200*M,220*M,None,0,0),(250*M,280*M,None,0,6)]
        instants=[210*M,220*M,279*M,280*M,500*M]
        self.assertEqual(list(a.active(series,instants)),
                         [None,(200*M,220*M,0),(200*M,220*M,0),(250*M,280*M,6),None])
        with self.assertRaises(ValueError):
            list(a.active([(200*M,280*M,None,1,1)],instants))

    def test_primary_missing_vs_impaired(self):
        source=a.evidence([event(.11,.14)])
        old=a.evidence([event(.09,.15)])
        v=a.opportunity([],source,100*M,200*M,205*M,225*M)
        u=a.opportunity(old,old,100*M,200*M,205*M,225*M)
        self.assertEqual((v['none_even_original'],v['none_after_loss_or_delay']),(0,1))
        self.assertEqual((u['none_even_original'],u['none_after_loss_or_delay']),(1,0))
        with self.assertRaises(ValueError):
            a.opportunity(source,old,100*M,200*M,205*M,225*M)

    def test_non_errors_in_denominator(self):
        data=cells()
        for code in (None,1,2,6):
            answer=None if code is None else (200*M,205*M,code)
            a.account(data,([0,100*M],[0,2]),225*M,answer,[],[])
        expected=dict(all=dict(absent=1,unknown=0,correct=1,uncertain=1,wrong=1),
                      first_250=dict(absent=1,correct=1,uncertain=1,wrong=1),
                      changed=dict(stable=1))
        a.check(data[2],expected)
        expected['changed']['stable']=0
        with self.assertRaises(ValueError):
            a.check(data[2],expected)


if __name__=='__main__':
    unittest.main()
