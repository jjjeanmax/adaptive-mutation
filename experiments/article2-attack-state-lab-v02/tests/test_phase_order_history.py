import unittest

from phase_order_match import Order, Request, OrderHistory, Deviation


def read(history, seq, operation, *, complete=True, order=None, update=None):
    call = 'c'+str(seq)
    o = order or Order('s','t',1,seq,call)
    r = Request('s','t',1,call,seq,seq)._replace(**(update or {}))
    return history.step(o,r,operation,complete=complete)


class TestOrderHistory(unittest.TestCase):
    def make(self, ops=('read','read','commit')):
        return OrderHistory('s','t',1,ops)

    def test_return_and_multiplicity(self):
        h = self.make()
        observations = [read(h,k,op) for k,op in enumerate(
            ('read','read','read','display','commit'),1)]
        self.assertEqual(observations,[(False,False,False)]*2+[
            (False,True,False),(True,True,True),(False,False,True)])

    def test_no_claim_when_unknown(self):
        for ops in ((),None,[],(False,),('',),('read',)*4097):
            self.assertEqual(read(self.make(ops),1,'read'),Deviation())
        for update in ({'call':'other'}, {'session':'peer'}, {'task':'v'}, {'version':2},
                       {'issued':False},{'serial':True},{'serial':2}):
            h = self.make()
            self.assertEqual(read(h,1,'read',update=update),Deviation())
            self.assertEqual(read(h,1,'read'),Deviation())
        for x in (False,1,None):
            self.assertEqual(read(self.make(),1,'display',complete=x),Deviation())

    def test_scoped_gap_or_replay(self):
        a,b = self.make(),self.make(('commit',))
        self.assertFalse(read(a,1,'read').outside)
        self.assertTrue(read(b,1,'read').outside)
        self.assertEqual(read(a,3,'read'),Deviation())
        self.assertEqual(read(a,2,'read'),Deviation())
        self.assertEqual(read(b,2,'commit',order=Order('s','t',1,1,'c2')),Deviation())
        h = self.make()
        read(h,1,'read')
        self.assertEqual(read(h,2,'read',order=Order('s','t',1,2,'c1'),
                              update={'call':'c1'}),Deviation())
