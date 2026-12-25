import unittest

import capture147 as a


class FeedTests(unittest.TestCase):
    def test_require_complete_window(self):
        src = a.Source('normal')
        src.commit(0, [(1,'z',False),(1,'a',True),(2,'s',False)])
        src.commit(199999999, [(1,'b',True)])
        src.commit(200000000, [(1,'c',True)])
        self.assertEqual(list(src.ready(200000000)),[])
        first,other = src.ready(200000001)
        self.assertEqual(first.keys, ('a','b','z'))
        self.assertEqual(first.successes,2)
        self.assertEqual(other.successes,0)
        self.assertEqual(list(src.ready(210000001)),[])
        self.assertEqual(list(src.ready(400000001))[0].keys, ('c',))

    def test_delayed(self):
        src = a.Source('late')
        src.commit(10, [(1,'a',True)])
        self.assertEqual(list(src.ready(300000000)),[])
        self.assertEqual(list(src.ready(300000001))[0].received,300000000)

    def test_bad_inputs(self):
        for option in ('foreign','wrong','off'):
            src = a.Source(option)
            src.commit(1,[(1,'r',True),(1,'t',False)])
            totals = tuple(src.ready(500000000))
            if option=='foreign':
                self.assertEqual(totals[0].keys,('not_a_member','t'))
            elif option=='wrong':
                self.assertEqual(totals[0].successes,2)
            else:
                self.assertEqual(totals,())

    def test_mask_is_not_available_in_current_tick(self):
        def pending(value):
            rows = [(0,('r','s',('a','b'),'GET'),('s',value))]
            steps = a.stream(rows,{},'empty',0)
            obs = next(steps)
            batch, closed = next(steps)
            return obs,batch,closed
        ok,fail = pending(200),pending(400)
        self.assertEqual(ok[:2],fail[:2])
        self.assertNotEqual(ok[2],fail[2])
