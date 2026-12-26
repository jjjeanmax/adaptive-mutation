"""Previous raw q0 must belong to a closed, matching observation group."""
from importlib.util import find_spec
import unittest

import capture184q as c
from phase_request_quiet import QuietHistory, Vote, Cautious
from test_catalog182 import item, ok, stream, Link, token


class Support(unittest.TestCase):
    def group(self, h, start, masks, end=None):
        names = tuple((f'r{i}',name) for i,name in enumerate(start))
        answers = h.begin(names,bytes(masks))
        self.assertTrue(h.close(tuple(Link(f'r{i}',v) for i,v in enumerate(end or start)),verified=True))
        return answers

    def test_quiet_requires_another_group(self):
        h = QuietHistory()
        no = Vote(1,63,63)
        self.assertEqual(self.group(h,'aa',[1,1]),(no,no))
        self.assertEqual(self.group(h,'ab',[1,1]),(Vote(1,1,1),no))
        self.assertEqual(self.group(h,'b',[1]),(Vote(1,1,1),))

    def test_history_is_raw_and_transitions_are_joint(self):
        for names,masks,end in (('ab',[1,63],'bc'),('ba',[63,1],'cb')):
            h = QuietHistory()
            self.group(h,names,masks,end)
            self.assertEqual(h.last,{'c':(True,False)})
            self.assertEqual(self.group(h,'c',[1]),(Vote(1,1,63),))
            self.assertEqual(self.group(h,'c',[1]),(Vote(1,1,1),))
            self.assertEqual(self.group(h,'cc',[1,4]),(Vote(1,1,1),Vote(4,4,4)))
            self.assertEqual(self.group(h,'c',[1]),(Vote(1,63,63),))

    def test_invalid_links_fail_closed(self):
        for end in ('cc','ba'):
            h = QuietHistory()
            h.begin((('1','a'),('2','b')),bytes([1,1]))
            self.assertFalse(h.close((Link('1',end[0]),Link('2',end[1])),verified=True))
            self.assertFalse(h.valid or h.last)
        h = QuietHistory()
        h.begin((('1','a'),('2','a')),bytes([1,1]))
        self.assertFalse(h.close((Link('1','b'),Link('2','c')),verified=True))
        h = QuietHistory()
        h.begin((('r','a'),),bytes([1]))
        self.assertFalse(h.close((Link('r','a'),),verified=False))
        self.assertFalse(h.last)

    def test_no_reentry_or_invalid_values(self):
        h = QuietHistory()
        h.begin((('r','a'),),bytes([1]))
        with self.assertRaises(ValueError):
            h.begin((('s','a'),),bytes([1]))
        for z in (b'',bytes([0]),bytes([64]),[1]):
            with self.assertRaises(ValueError):
                QuietHistory().begin((('r','a'),),z)

    def test_whole_lattice(self):
        for u in range(1,64):
            h = QuietHistory()
            for v in range(1,64):
                self.group(h,'a',[u])
                got, = self.group(h,'a',[v])
                self.assertEqual(got.raw,v)
                self.assertTrue(all(x&v==v for x in got))
                self.assertEqual(got.supported,v if v!=1 or u==1 else 63)

    @unittest.skipUnless(find_spec('_phase_frontier'),'optional extension')
    def test_service_receipt_and_mismatch(self):
        obs = stream(Cautious)
        for i in range(2):
            x = item(i)
            xs = (x,)
            payload = obs.submit(i,xs,xs,i+1,i+1,1)
            self.assertIsInstance(payload,bytes)
            self.assertEqual(len(payload),1)
            self.assertEqual(obs.commit((Link(token(i),token(0)),),
                                        (ok(x,i+1,1,1),)),i==0)
        self.assertFalse(obs.valid or obs.quiet.valid or obs.quiet.last)
