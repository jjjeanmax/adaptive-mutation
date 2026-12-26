"""Synthetic tests for the passive selector and its dependency on prior groups."""
import unittest
import diagnostic173 as d
from phase_request_series import Query, Intake, Link


def batch(t,i,*,key='s',after='s',host=1,obj=7):
    name = f'r{i}'
    item = Intake(Query(name,key,obj,'GET'),host)
    return t,((i,item,Link(name,after)),)


class Diagnostic(unittest.TestCase):
    def test_stricter_checks_and_no_feedback(self):
        groups = [batch(i+1,i) for i in range(5)]
        base = [2,2,63,2,63]
        visible = [2]*5
        a = d.project(groups,set(),base,visible,visible)
        self.assertEqual(a[2][1],(False,True,True))
        self.assertEqual(a[4][1],(False,True,True))
        base[2] = 2
        b = d.project(groups,set(),base,visible,visible)
        self.assertEqual(b[4][1],(True,True,True))

    def test_rotation_and_no_cross_key(self):
        groups = [batch(10,0),batch(20,1,after='next'),
                  batch(30,2,key='next',after='next',obj=2)]
        base,other = [2,2,63],[2]*3
        self.assertEqual(d.project(groups,set(),base,other,other)[2][1],(False,True,False))
        groups[2] = batch(30,2,key='new',after='new')
        self.assertEqual(d.project(groups,set(),base,other,other)[2][1],(False,False,False))

    def test_hidden_metadata_irrelevant(self):
        groups = [batch(10*i+1,i) for i in range(5)]
        base = [2,2,2,63,63]
        visible = [2,2,2,63,2]
        before = d.project(groups,{3},base,visible,[2]*5)
        groups[3] = batch(31,3,host=333,obj=999)
        after = d.project(groups,{3},base,visible,[2]*5)
        self.assertEqual(before,after)
        self.assertEqual(before[3][0],(63,2,2,2,2,2))
        self.assertEqual(before[4][1],(False,False,False))

    def test_same_time_peers_do_not_supply_evidence(self):
        current = batch(20,1)[1]+batch(20,2)[1]
        a = d.project([batch(10,0),(20,current)],set(),[2,2,63],[2]*3,[2]*3)
        b = d.project([batch(10,0),(20,current[::-1])],set(),[2,2,63],[2]*3,[2]*3)
        self.assertEqual(a,b)
        self.assertEqual(a[2][1],(False,False,False))

    def test_all_orders_required(self):
        simultaneous = batch(10,0,host=2)[1]+batch(10,1)[1]
        a = d.project([(10,simultaneous),batch(20,2),batch(30,3)],
                      set(),[2,2,2,63],[2]*4,[2]*4)
        self.assertEqual(a[3][1],(False,False,False))


if __name__=='__main__':
    unittest.main()
