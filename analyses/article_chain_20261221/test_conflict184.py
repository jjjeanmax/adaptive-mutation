"""Only earlier conflicting answers can widen the current singleton."""
import unittest
from importlib.util import find_spec

import capture184c as c
from phase_request_conflict import ConflictHistory, ConflictGuard
from test_catalog182 import item, ok, stream, Link, token


class Conflict(unittest.TestCase):
    def group(self,h,masks):
        names = tuple((f'x{i}','key') for i in range(len(masks)))
        answers = h.begin(names,bytes(masks))
        self.assertTrue(h.close(tuple(Link(k,n) for k,n in names),verified=True))
        return answers

    def test_all_masks(self):
        for m in range(1,64):
            h = ConflictHistory()
            self.assertEqual(self.group(h,[m])[0],(m,m,m))
            self.assertEqual(self.group(h,[1])[0],
                             (1,1 if m&1 else 63,63 if m>1 and not m&(m-1) else 1))
            self.assertEqual(self.group(h,[1])[0],(1,1,1))

    def test_joint_group_and_no_self_confirmation(self):
        h = ConflictHistory()
        self.assertEqual(self.group(h,[2,1])[1],(1,1,1))
        self.assertEqual(self.group(h,[1,1]),((1,63,63),)*2)
        self.assertEqual(self.group(h,[1,63])[0],(1,1,1))
        self.assertEqual(self.group(h,[1])[0],(1,1,1))

    def test_chain_rotation(self):
        h = ConflictHistory()
        h.begin((('r','before'),('s','middle')),bytes([4,1]))
        self.assertTrue(h.close((Link('s','after'),Link('r','middle')),verified=True))
        self.assertEqual(h.begin((('t','after'),('v','other')),bytes([1,1])),
                         ((1,63,63),(1,1,1)))
        self.assertFalse(h.close((),verified=True))
        self.assertFalse(h.valid)

    def test_invalid_mask_no_retention(self):
        h = ConflictHistory()
        self.group(h,[2])
        with self.assertRaises(ValueError):
            h.begin((('r','key'),),bytes([0]))
        self.assertFalse(h.valid or h.any_conflict.last or h.explicit_conflict.last)

    @unittest.skipUnless(find_spec('_phase_frontier'),'optional extension')
    def test_observer_closes(self):
        h = stream(ConflictGuard)
        for i in range(2):
            xs = (item(i),)
            self.assertEqual(len(h.submit(i,xs,xs,i+1,i+1,1)),1)
            self.assertTrue(h.commit((Link(token(i),token(0)),),(ok(xs[0],i+1,i+1),)))
        self.assertTrue(h.quiet.valid)
