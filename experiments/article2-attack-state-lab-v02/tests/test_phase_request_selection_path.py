import itertools
import unittest

from phase_request_selection_path import Request, infer, at_use, UNKNOWN


def grid(bits):
    return [Request(11,7,i//2,i%2,v) for i,v in enumerate(bits)]


def path(rows):
    return infer(11,7,True,rows).path


class SelectionPath(unittest.TestCase):
    def test_boolean_rules(self):
        for bits in itertools.product(range(2),repeat=4):
            flips = {k for k in (1,2) if any(bits[j]!=bits[j^k] for j in range(4))}
            expected = {(): 'fixed',(1,):'queue',(2,):'direct',(1,2):'joint'}[tuple(sorted(flips))]
            for perm in itertools.permutations(grid(bits)):
                self.assertEqual(path(perm),expected)

    def test_dropout(self):
        rows = grid((0,0,1,1))
        for i in range(4):
            self.assertEqual(path(rows[:i]+rows[i+1:]),UNKNOWN)

    def test_duplicate(self):
        rows = grid((0,0,1,1))
        self.assertEqual(path(rows+rows[:1]),UNKNOWN)
        self.assertEqual(path(rows[1:]+rows[-1:]),UNKNOWN)

    def test_binding(self):
        rows = grid((0,0,1,1))
        for k in ('task','generation','data_swap','queue_swap','section'):
            for v in (None,False,23,-1,1.0):
                self.assertEqual(path([rows[0]._replace(**{k:v})]+rows[1:]),UNKNOWN)

    def test_symmetric(self):
        self.assertEqual(infer(11,7,False,grid((0,0,0,0))).path,UNKNOWN)

    def test_at_use(self):
        r = infer(11,7,True,grid((0,1,0,1)))
        self.assertEqual(at_use(r,11,7),'queue')
        self.assertEqual(at_use(r,11,8),UNKNOWN)
        self.assertEqual(at_use(r,7,7),UNKNOWN)


if __name__=='__main__':
    unittest.main()
