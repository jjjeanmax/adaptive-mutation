import unittest

from phase_dispatch447 import QueueEstimate, Ticket, ARMS


class Rule:
    def __init__(self):
        self.seen = []

    def lookup(self,histories,codes,op,other):
        self.seen.append((histories,codes,op,other))
        return (1,2),(4,4),(8,8),(2,1),(4,2)


class DispatchTests(unittest.TestCase):
    def test_consumed_on_error(self):
        owner,task = object(),object()
        for bad in ((owner,object(),"C"),(object(),task,"C"),(owner,task,"H")):
            ticket = Ticket(owner,task,"C",11)
            with self.assertRaises(ValueError):
                ticket.consume(*bad)
            with self.assertRaises(ValueError):
                ticket.consume(owner,task,"C")

    def test_at_most_once(self):
        owner,task = object(),object()
        t = Ticket(owner,task,"C",42)
        self.assertEqual(t.consume(owner,task,"C"),42)
        with self.assertRaises(ValueError):
            t.consume(owner,task,"C")

    def test_no_lookahead_and_loss(self):
        f = Rule()
        d = QueueEstimate(f)
        d.accept(0,"H")
        v = d.issue(0)
        self.assertEqual(v[ARMS.index("drop")],3)
        self.assertIsNone(f.seen[0][-1])
        d.accept(1,"C")
        d.issue(1)
        self.assertEqual(f.seen[-1][-1],"H")
        d.finish({1:200,0:401})
        d.accept(1,"G")
        d.issue(1)
        self.assertEqual(f.seen[-2][1],(401,200))
        self.assertEqual(f.seen[-1][1],(None,None))
        self.assertIsNone(f.seen[-1][-1])

    def test_joint_and_split(self):
        f = Rule()
        d = QueueEstimate(f)
        d.accept(1,"H")
        d.accept(0,"C")
        d.issue(1)
        self.assertEqual(f.seen[0][2:],("H","C"))
        with self.assertRaises(ValueError):
            d.issue(1)
        with self.assertRaises(ValueError):
            d.finish({1:200})

    def test_unseen_partner_cannot_change_own_mask(self):
        from phase_dispatch447 import Rule as Fitted
        from phase_transition446 import Training
        from phase_marginal447 import Counts
        rows = [(("C",),200,"H",2)] + [(("C",),401,"H",4)] * 4
        model = Training([(h,a,None,q) for h,code,a,q in rows])
        def answer(history, op):
            return 1,1,1,1
        rule = Fitted(answer, model, Counts(rows))
        h = ((("C",False),None),)
        v = ((("G",False),None),)
        for peer, code in ((v,404),(h,200),((),None)):
            result = rule.lookup((h,peer),(200,code),"H",None)
            self.assertEqual(result[3][0],4)
            self.assertEqual(result[4][0],16)

    def test_incomplete(self):
        d = QueueEstimate(Rule())
        with self.assertRaises(ValueError):
            d.issue(1)
        with self.assertRaises(ValueError):
            d.accept(True,"H")
        d.accept(0,"G")
        with self.assertRaises(ValueError):
            d.accept(0,"H")
        d.issue(0)
        with self.assertRaises(ValueError):
            d.finish({})
