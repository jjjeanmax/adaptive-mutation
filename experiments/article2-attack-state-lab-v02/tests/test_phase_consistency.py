import unittest

from phase_consistency import excluded, links


def auth(owner='a', t=1000, ok=True):
    return owner, t, dict(source='auth', success=ok)


def reply(owner='b', t=101000, status=200, method='POST'):
    return owner, t, dict(source='http', status=status, method=method, bytes=42)


class Consistency(unittest.TestCase):
    def test_strict_order_and_inclusive_horizon(self):
        for delta, mask in ((0,set()),(1,{0,1}),(100000,{0,1}),(100001,set())):
            self.assertEqual(excluded([auth(),reply(t=1000+delta)]),mask)

    def test_no_conflict(self):
        batch=[auth(),reply('a')]
        self.assertEqual(links(batch),((0,1),))
        self.assertFalse(excluded(batch))

    def test_consistent_result_required(self):
        self.assertFalse(excluded([auth(),reply(method='GET')]))
        self.assertFalse(excluded([auth(),reply(status=401)]))
        self.assertEqual(excluded([auth(ok=False),reply(status=401)]),{0,1})

    def test_ambiguity_in_either_direction(self):
        self.assertFalse(links([auth(),auth('b'),reply()]))
        self.assertFalse(links([auth(),reply(),reply('a')]))

    def test_flow_match(self):
        row=('a',1000,dict(source='flow',bytes=42))
        self.assertEqual(excluded([row,reply()]),{0,1})
        self.assertFalse(excluded([row,reply(status=401)]))
        self.assertFalse(excluded([row,auth(),reply()]))
        row[2]['bytes']=43
        self.assertFalse(excluded([row,reply()]))

    def test_invalid_times(self):
        for t in (999,-1,1000.5,True):
            with self.assertRaises(ValueError):
                links([auth(),reply(t=t)])
