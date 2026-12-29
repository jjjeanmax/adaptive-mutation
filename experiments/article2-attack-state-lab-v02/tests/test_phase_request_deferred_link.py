import unittest

from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, OPEN
from phase_request_deferred_link import DeferredLink, LIMIT
from phase_request_opening_ledger import Authorization, Receipt
from phase_request_streaming_union import Call, Note, Result
from phase_request_two_lines import ALL, SCALE


class LateEvidenceTests(unittest.TestCase):
    def make(self, order='strict', late='journal', *, prior=1, slot=1, grant=10, pos=2):
        tree = dict(phase=[[-1,0,0,0,0,SCALE,0]], owner=[[-1,SCALE,0]],
                    threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT)
        m = DeferredLink((CompletionModel(tree),{}), {k:[ALL] for k in 'DCOHJRX'},
                         order=order,late=late)
        m.issue(prior,'s',Call('prev','a','POST',0,OPEN),position=slot)
        m.close(Result('prev','a',401,False),False,0,True)
        m.register(Receipt('prev','a','a',prior,prior,False))
        m.register(Note('prev','a','a',prior,prior,False))
        m.register(Authorization('exchange','a','b','s',grant,True),position=pos)
        return m

    def read(self, m, name='first', when=12, ordinal=3, site='s'):
        answer = m.issue(when,site,Call(name,'b','GET',0,CATALOG),position=ordinal)
        self.assertIn(answer,range(1,64))
        m.close(Result(name,'b',200,False),None,10,False)
        return answer

    def ack(self, m, at=12, old='a'):
        m.register(Receipt('exchange',old,'b',at,at,True))

    def test_strictly_later(self):
        for mode in ('off','clock','journal'):
            m = self.make(late=mode)
            initial = self.read(m)
            self.ack(m)
            self.read(m,'same',12,4)
            self.assertEqual(m.linked,0)
            self.read(m,'after',13,5)
            self.assertEqual(m.delayed,int(mode!='off'))
            self.assertEqual(initial,self.read(self.make(late='off')))

    def test_both_channels(self):
        m = self.make()
        self.read(m)
        self.read(m,'other',15,4)
        self.assertEqual(m.linked,0)
        self.ack(m,15)
        self.read(m,'later',17,5)
        self.assertEqual(m.delayed,1)
        self.read(m,'last',19,6)
        self.assertEqual(m.linked,1)

    def test_tied_authorization(self):
        for mode, pos, ok in (('clock',2,0),('journal',None,0),('journal',3,0),
                              ('journal',4,0),('journal',2,1)):
            m = self.make(late=mode, grant=12, pos=pos)
            self.read(m)
            self.ack(m)
            self.read(m,'next',15,5)
            self.assertEqual(m.delayed,ok)

    def test_old_boundary(self):
        for order, pos, expected in (('strict',2,0),('tied',2,1),('journal',2,1),
                                     ('journal',None,0),('journal',0,0)):
            m = self.make(order,prior=10,pos=pos)
            self.ack(m,11)
            self.read(m)
            self.assertEqual(m.linked,expected)

    def test_reject_ambiguous(self):
        for kind in ('wrong','repeat','successor','site'):
            m = self.make()
            self.read(m,site='x' if kind=='site' else 's')
            self.ack(m,12,'z' if kind=='wrong' else 'a')
            if kind=='repeat':
                self.ack(m)
            if kind=='successor':
                m.register(Authorization('another','a','c','s',12,True),position=4)
            self.read(m,'after',15,5)
            self.assertEqual(m.linked,0)

    def test_window_limit(self):
        for n in (LIMIT,LIMIT+1):
            m = self.make()
            for j in range(n):
                self.read(m,str(j),12+j,3+j)
            self.ack(m,12+n)
            self.read(m,'last',13+n,3+n)
            self.assertEqual(m.delayed,int(n==LIMIT))

    def test_integrity(self):
        m = self.make()
        self.read(m)
        with self.assertRaises(ValueError):
            self.read(m)
        with self.assertRaises(ValueError):
            self.read(m,'next',14,5)

    def test_retirement(self):
        m = self.make()
        self.read(m)
        self.ack(m)
        self.read(m,'next',15,4)
        with self.assertRaises(ValueError):
            m.issue(20,'s',Call('old','a','GET',0,CATALOG),position=5)
