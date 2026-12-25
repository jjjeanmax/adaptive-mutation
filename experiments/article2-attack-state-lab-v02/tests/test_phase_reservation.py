"""Check both concurrent-source failures and the table-specific implication."""
import unittest
from phase_handoff import ALL, Invocation, Insert, Ticket
from phase_reservation import Booking, corroborate


class ReservationTest(unittest.TestCase):
    def setUp(self):
        self.key = Invocation('s','task',2,'call')
        self.ticket = Ticket(self.key,((0,1),(1,2)))
        self.event = Insert(self.key,2,('k','body'),'bit',100,110)
        self.booking = Booking(self.key,1,80,90)

    def test_explicit_bounds(self):
        def step(changed,complete_values):
            return corroborate(self.ticket,self.event,120,self.booking,exercise=True,
                               changed=changed,complete_values=complete_values)
        self.assertEqual(step(True,True),(3,))
        for signal,guarantee in ((None,True),(False,True),(True,False),(True,None)):
            self.assertEqual(step(signal,guarantee),(2,3))
        self.assertEqual(step(1,True),ALL)
        self.assertEqual(corroborate(self.ticket,self.event,120,self.booking),ALL)

    def test_unavailable(self):
        for evidence in (None,self.booking._replace(committed=95),
                         self.booking._replace(arrived=100),self.booking._replace(recipient=True),
                         self.booking._replace(recipient=0),
                         self.booking._replace(key=self.key._replace(serial=1)),
                         self.booking._replace(key=self.key._replace(task='neighbor'))):
            self.assertEqual(corroborate(self.ticket,self.event,120,evidence,exercise=True),ALL)

    def test_two_coherent_records_can_be_wrong(self):
        wrong = Ticket(self.key,((0,2),(1,2)))
        alt = self.booking._replace(recipient=2)
        self.assertEqual(corroborate(wrong,self.event,120,self.booking,exercise=True),ALL)
        self.assertEqual(corroborate(wrong,self.event,120,alt,exercise=True),(0,))
        self.assertEqual(corroborate(self.ticket,self.event,120,alt,exercise=True),ALL)
