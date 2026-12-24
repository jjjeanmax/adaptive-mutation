"""Only synthetic local packets. The held answer and the latest cut differ."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from evidence112 import classify, inspect, summary

MS=1_000_000


def event(a,b,kind='GET'):
    return dict(occurred_s=a/1000,received_s=b/1000,
                source='http' if kind in ('GET','POST') else kind,method=kind)


def run(events,changes=None,*,left=200,right=700,lag=5):
    grid=[i*50 for i in range(4,14)]
    ends=[(t+lag)*MS for t in grid]
    steps=[]
    for i,cut in enumerate(grid):
        shift,code=(changes or {}).get(cut,(0,6))
        steps.append((cut*MS,ends[i+shift],None,shift,code))
    return inspect(left*MS,right*MS,events,ends,steps,[t/1000 for t in grid])


class Evidence(unittest.TestCase):
    def test_strict_cut_and_inclusive_start(self):
        state,c=run([event(199,225),event(200,245),event(215,250,'POST')],{250:(0,5)})
        self.assertEqual(state,'hit')
        self.assertEqual((c['processed'],c['selected'],c['GET'],c['POST']),(2,1,1,0))

    def test_strict_end_and_previous_request(self):
        state,c=run([event(240,250),event(305,305)],{200:(0,5),300:(0,5)},right=305)
        self.assertEqual(state,'miss')
        self.assertEqual((c['arrived'],c['processed'],c['no_selected']),(1,0,1))

    def test_superseded_in_one_packet(self):
        state,c=run([event(240,275,'flow')],{250:(1,5),300:(0,6)})
        self.assertEqual((state,c['flow']),('miss',1))

    def test_during_wait(self):
        state,c=run([event(201,285,'auth')],{250:(1,5),300:(1,6)})
        self.assertEqual(state,'hit')
        self.assertEqual((c['auth'],c['at_request'],c['obtained_while_waiting']),(1,0,1))

    def test_arrival_after_last_cut(self):
        state,c=run([event(201,430),event(205,450)],{450:(0,5)})
        self.assertEqual(state,'late')
        self.assertEqual((c['arrived'],c['processed'],c['at_first_q5']),(2,0,1))

    def test_delivered_exactly_at_deadline(self):
        state,c=run([event(202,249),event(205,450)],{400:(0,5)},lag=50)
        self.assertEqual((state,c['arrived'],c['selected']),('hit',2,1))

    def test_no_eligible_slot(self):
        state,c=run([event(201,225)],right=250)
        self.assertEqual((state,c['no_cut'],c['no_held'],c['no_arrival']),('miss',1,1,0))

    def test_fractional_transition(self):
        state,c=run([event(200,210),event(201,220)],{250:(0,5)},left=Decimal('200.0000001'))
        self.assertEqual((state,c['selected']),('hit',1))

    def test_absence_vs_failure(self):
        data=summary([run([]),run([event(202,240)]),run([],{250:(0,5)})])
        self.assertEqual(data['miss']['n'],2)
        self.assertEqual(data['miss']['no_processed'],1)
        self.assertEqual(data['hit']['first_q5_no_event'],1)

    def test_noncausal_event(self):
        with self.assertRaises(ValueError):
            classify([event(250,245)],200*MS,300*MS)


if __name__=='__main__':
    unittest.main()
