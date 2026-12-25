import unittest

from phase_request_attested import (Check, Channel, Corroborated, Entry, Estimate,
                                    Window, index, match, refine)
from phase_request_history import ALL
from phase_request_series import Link
from phase_request_recovery import Missing
from test_phase_request_continuity import new
from test_phase_request_recurrence import item


def window(bits, host=1):
    w = Window().append(Entry(item(0).query, 2, None))
    for j, b in enumerate(bits):
        w = w.append(Entry(item(j, method='POST').query, host, b))
    return w


def close(ch, i, name='a', after='a', bit=True):
    c = item(i, method='POST', key=name)
    r = str(i)
    assert ch.commit(i, (c,), (Link(r, after),), (Check(r, name, after, 1, i, bit),))


class TestAttested(unittest.TestCase):
    def test_support_is_not_certainty(self):
        for n in range(5):
            out = refine([window([True]*n)], item(9), ALL)
            self.assertEqual(out.conditional, 1 if n >= 2 else ALL)
            self.assertEqual(out.robust, 1 if n >= 3 else ALL)
            self.assertEqual(out.after, ALL)

    def test_no_override_or_invention(self):
        path = window([True]*4)
        for mask in (2, 4, 8, 16, 32, 6, 62):
            self.assertEqual(set(refine([path], item(0), mask)), {mask})
        self.assertEqual(refine([path], item(0), 9).robust, 1)
        self.assertEqual(refine([path], Missing('x','a'), ALL), Estimate())
        self.assertEqual(refine([path, Window()], item(0), ALL), Estimate())

    def test_same_object_and_service(self):
        w = window([False]*3 + [True])
        self.assertEqual(refine([w], item(5), 9), Estimate(9, 9, 8, 8, 9))
        for bad in (w._replace(diverse=False), window([False, False, None, True]),
                    w._replace(rows=w.rows[:-1]+((1, 8, 'POST', True),)),
                    w.append(Entry(item(5).query, None, None))):
            self.assertEqual(refine([bad], item(7), ALL), Estimate())
        self.assertEqual(refine([w], item(7, 3), ALL), Estimate())
        self.assertEqual(refine([w], item(7, method='POST'), ALL), Estimate())
        extended = w.append(Entry(item(5).query, 1, None))
        self.assertEqual(refine([extended], item(6), ALL).conditional, 8)

    def test_window_counts_absent_checks(self):
        self.assertEqual(refine([window([True, True]+[None]*10)], item(13), ALL).routine, 1)
        self.assertEqual(refine([window([True, True]+[None]*11)], item(13), ALL), Estimate())
        w = window([True, True, None, False, False])
        self.assertEqual(refine([w], item(6), ALL), Estimate())

    def test_identity_and_receipt(self):
        c = Check('1','a','b',1,11,True)
        link = Link('1','b')
        for bad in (c._replace(before='x'), c._replace(after='x'), c._replace(service=2),
                    c._replace(request='2'), c._replace(success=1), c._replace(service=True),
                    c._replace(received=12), c._replace(received=-1), c._replace(received=True)):
            self.assertIsNone(match(11,bad,item(1),link))
        self.assertTrue(match(11,c,item(1),link))
        self.assertFalse(match(11,c._replace(success=False),item(1),link))
        self.assertIsNone(index((c,c))['1'])
        self.assertIsNone(index((c,c,c))['1'])
        self.assertEqual(index([c]), {})
        self.assertEqual(index((c,(),)), {})

    def test_no_lookahead_and_no_cross_task(self):
        ch = Channel()
        close(ch, 1)
        earlier = ch.predict((item(2),), (ALL,))
        close(ch, 2, after='b')
        self.assertEqual(earlier, (Estimate(),))
        a, b = ch.predict((item(3,key='c'),item(4,key='b')), (ALL,ALL))
        self.assertEqual(a, Estimate())
        self.assertEqual(b.routine, 1)
        self.assertNotIn('a', ch.paths)

    def test_erased_call_has_no_bit(self):
        ch = Channel()
        close(ch, 1)
        self.assertTrue(ch.commit(2,(Missing('2','a'),),(Link('2','a'),),
                                  (Check('2','a','a',1,2,True),)))
        self.assertEqual(ch.predict((item(3),),(ALL,)), (Estimate(),))

    def test_all_orders_required(self):
        for order in ((3,4), (4,3)):
            ch = Channel()
            close(ch, 1)
            close(ch, 2, bit=False)
            self.assertTrue(ch.commit(4, tuple(item(i) for i in order),
                tuple(Link(str(i),'a') for i in order),
                tuple(Check(str(i),'a','a',1,4,i==4) for i in order)))
            self.assertEqual(len(ch.paths['a']), 2)
            self.assertEqual(ch.predict((item(5),),(ALL,)), (Estimate(),))

    def test_incomplete_or_duplicate_kills_history(self):
        for fail in ('duplicate','incomplete','double'):
            obs = Corroborated(new())
            obs.begin(1,(item(1),),complete=True)
            if fail != 'double':
                self.assertTrue(obs.finish((Link('1','a'),)))
            answers = obs.begin(2,(item(1 if fail=='duplicate' else 2),),
                                complete=fail!='incomplete')
            self.assertEqual(answers,(Estimate(),))
            self.assertFalse(obs.valid)
            self.assertFalse(obs.finish(()))
            self.assertEqual(obs.begin(3,(item(3),),complete=True),(Estimate(),))

    def test_requires_fresh_observer_and_verified_links(self):
        base = new()
        base.begin(1,(item(1),),complete=True)
        with self.assertRaises(ValueError):
            Corroborated(base)
        obs = Corroborated(new())
        obs.begin(1,(item(1),),complete=True)
        self.assertFalse(obs.finish((Link('2','a'),)))
        self.assertFalse(obs.valid)
        self.assertEqual(obs._history.paths,{})
