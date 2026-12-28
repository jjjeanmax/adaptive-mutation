"""An opening receipt must refer to the current accepted call on its own stream."""
import unittest
from phase_request_opening_receipt import choose
from phase_request_ordered_receiver import Request, Finish, Receiver, ALL


class Model:
    def __init__(self, mask=1, vote=1):
        self.items = (mask,mask,vote,vote)

    def issue(self,*args):
        return self.items*3


def trial(model=None,*,kind=3,mark=200,site=0,op=2,method='GET'):
    receiver = Receiver(model or Model())
    first = receiver.begin(1,Request('a','s','POST',0,kind))
    if not receiver.accept(first):
        raise AssertionError("receipt")
    proof = receiver.close(first,Finish('a','v',mark))
    read = Request('b','v',method,site,op)
    ticket = receiver.begin(1,read,proof=proof)
    return receiver,ticket,proof


class ReceiptTests(unittest.TestCase):
    def test_compare_agreement(self):
        for tree,vote,target in ((1,1,(ALL,1,1)),(8,8,(ALL,8,8)),(8,1,(ALL,8,ALL)),
                                 (1,8,(ALL,1,ALL)),(9,9,(ALL,)*3)):
            obs,ticket,proof = trial(Model(tree,vote))
            self.assertTrue(obs.accept(ticket))
            self.assertEqual(choose(obs,ticket,ALL,proof),target)
            for original in range(1,ALL):
                self.assertEqual(choose(obs,ticket,original,proof),(original,)*3)

    def test_reject_other_origins(self):
        obs,ticket,proof = trial()
        _,_,other = trial()
        self.assertTrue(obs.accept(ticket))
        for bad in (other,None,object()):
            self.assertEqual(choose(obs,ticket,ALL,bad),(ALL,)*3)
        self.assertEqual(choose(obs,ticket,ALL,proof),(ALL,1,1))

    def test_incomplete_or_unrelated_opening(self):
        for change in (dict(kind=0),dict(mark=None),dict(mark=401),dict(site=1),
                       dict(op=0),dict(method='POST'),dict(kind=4)):
            obs,ticket,proof = trial(**change)
            self.assertTrue(obs.accept(ticket))
            self.assertEqual(choose(obs,ticket,ALL,proof),(ALL,)*3)

    def test_outside_acceptance(self):
        obs,ticket,proof = trial()
        self.assertEqual(choose(obs,ticket,1,proof),(ALL,)*3)
        self.assertTrue(obs.accept(ticket))
        obs.close(ticket,Finish('b','v',200))
        self.assertEqual(choose(obs,ticket,1,proof),(ALL,)*3)
