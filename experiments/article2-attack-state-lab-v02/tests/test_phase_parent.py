"""No task label or output may travel on a bare or retrospective edge."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_parent import (ALL, Transfer, Invocation, Link, train, attribute, phase_candidates,
                          contradictions, screen)


class Parent(unittest.TestCase):
    def setUp(self):
        self.link = Link('s','c','p','CHILD_OF',('caller','op'),('receiver','op'))
        self.owner = Invocation('s','a',1,'p')
        self.receipt = Transfer(self.owner,'s','p','c',1,2)
        self.args = dict(owner=self.owner, link=self.link, receipt=self.receipt,
                         permitted=frozenset({self.link.caller+self.link.receiver}),
                         start_ns=1, cut_ns=3, expires_ns=8)

    def test_require_proof(self):
        self.assertEqual(phase_candidates((0,3,5),(3,),**self.args),(3,))
        for key, value in (('receipt',None), ('cut_ns',2), ('expires_ns',3),
                           ('owner', self.owner._replace(serial=2)),
                           ('owner', self.owner._replace(task='b')),
                           ('start_ns',2), ('link',self.link._replace(kind='FOLLOWS_FROM')),
                           ('permitted',None),('permitted',frozenset())):
            self.assertEqual(phase_candidates((0,3,5),(3,),**dict(self.args,**{key:value})),(0,3,5))
        self.assertEqual(phase_candidates((3,),(5,),**self.args),ALL)
        self.assertEqual(phase_candidates((True,),(3,),**self.args),ALL)

    def test_conflict(self):
        for key, value in (('received_ns',0), ('trace','x'), ('child','d'), ('parent','p2'),
                           ('owner',self.owner._replace(serial=True))):
            wrong = self.receipt._replace(**{key:value})
            args = dict(self.args,receipt=wrong)
            self.assertEqual(phase_candidates(ALL,(5,),**args), ALL)

    def test_fit(self):
        pair = (self.link, self.link)
        self.assertFalse(train([pair]*4, True))
        examples = [(self.link._replace(trace=str(i)),)*2 for i in range(3)]
        allowed = train(examples,True)
        self.assertEqual(attribute(self.link,allowed,True).parent, 'p')
        self.assertIsNone(attribute(self.link._replace(caller=('a','x')),allowed,True).parent)
        for changed in (None, self.link._replace(parent='r'),self.link._replace(kind='FOLLOWS_FROM')):
            self.assertFalse(train(examples+[(self.link,changed)], True))
        self.assertIsNone(attribute(self.link._replace(parent='c')).parent)

    def test_comparison_only(self):
        alt = self.link._replace(caller=('a','x'))
        pairs = [(self.link,self.link),(alt,alt._replace(kind='FOLLOWS_FROM'))]
        pairs_only = contradictions(pairs,True)
        self.assertEqual(screen(self.link,pairs_only,True).reason,'seen')
        self.assertIsNone(screen(alt,pairs_only,True).parent)
        self.assertIsNone(screen(self.link,contradictions(pairs,False),False).parent)
        novel = self.link._replace(receiver=('new','op'))
        self.assertEqual(screen(novel,pairs_only,True).reason,'unseen')
        # A diagnostic veto list must not authorize online use.
        bad = dict(self.args,permitted=pairs_only)
        self.assertEqual(phase_candidates(ALL,(5,),**bad),ALL)
