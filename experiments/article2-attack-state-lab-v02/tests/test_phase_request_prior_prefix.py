import unittest

from phase_request_prior_prefix import Observer, View, Votes, Evidence, combine, votes
from test_phase_request_prefix import get, LIMIT, Link, FIRST


PAIR = (('GET',200,True),)*2
OBS = Evidence(FIRST,PAIR)
MIXED = ((1,20,0,0,0,0),(1,5,0,0,0,0),3)
Q1 = ((0,20,0,0,0,0),(0,5,0,0,0,0),4)
TABLE = ({FIRST:MIXED},{OBS.key(True):Q1},{OBS.key(False):Q1})


class ConditionalTest(unittest.TestCase):
    def test_need_both_projections(self):
        self.assertEqual(votes(TABLE,OBS),Votes(3,2,2))
        self.assertEqual(votes((TABLE[0],{},TABLE[2]),OBS),Votes(3,2,3))
        self.assertEqual(votes(TABLE,Evidence(FIRST)),Votes(3,3,3))
        self.assertEqual(votes(TABLE,Evidence()),Votes())

    def test_differing_early_replies_do_not_change(self):
        v = votes(TABLE,OBS)
        self.assertEqual(combine(v,63,fixed=False),63)
        self.assertEqual(combine(v,63,fixed=1),63)
        self.assertEqual(combine(v,1,fixed=False,union=True),1)
        self.assertEqual(combine(v,1,fixed=True),1)
        self.assertEqual(combine(v,1,fixed=True,union=True),3)
        self.assertEqual(combine(v,2,fixed=True,union=True),2)
        self.assertEqual(combine(v,8,fixed=True,union=True),10)

    def test_prior_pair_after_idle_and_loss(self):
        for fault in (None,1,2,3):
            h = Observer(TABLE)
            for i,(time,host) in enumerate(((0,1),(1,1),(LIMIT+2,0),(LIMIT+3,1)),1):
                h.begin(time,(get(i,service=host),),complete=True)
                decision, = h.issue((63,),fixed=(True,))
                if i==4:
                    self.assertEqual(decision,{None:2,1:3,2:3,3:63}[fault])
                self.assertTrue(h.close((Link(str(i),'a'),),
                                        {} if fault==i else {str(i):200},verified=True))

    def test_no_mix_across_lines(self):
        v = View()
        for i in range(3):
            who = 'a' if i<2 else 'b'
            v.begin(i,(get(i,who),),complete=True)
            v.close((Link(str(i),who),),{str(i):200},verified=True)
        self.assertEqual(v.begin(3,(get(3,'b',1),),complete=True),(Evidence(FIRST),))

    def test_close_before_issue_and_reissue_fail_closed(self):
        h = Observer(TABLE)
        h.begin(0,(get(0),),complete=True)
        self.assertFalse(h.close((Link('0','a'),),{},verified=True))
        self.assertEqual(h.issue((1,),fixed=(True,)),(63,))
        h = Observer(TABLE)
        h.begin(0,(get(0),),complete=True)
        self.assertEqual(h.issue((1,),fixed=(True,)),(1,))
        self.assertEqual(h.issue((1,),fixed=(True,)),(63,))
        self.assertFalse(h.valid)

    def test_each_call_gets_a_reply_on_bad_certificate(self):
        h = Observer(TABLE)
        h.begin(0,(get(0),get(1)),complete=True)
        self.assertEqual(h.issue((1,2),fixed=(True,)),(63,63))
        self.assertFalse(h.valid)
