import unittest
from itertools import product
from phase_request_alignment import Alignment
from phase_request_template import Template, Prefix
from phase_request_history import Query


def setup(statuses=(200,404,200)):
    doc = Template('t','v',0,200,tuple(('GET',0,k) for k in statuses))
    return doc,Alignment(doc,'t','v')


def query(i):
    return Query(str(i),'s',0,'GET')


class Tests(unittest.TestCase):
    def test_repeat_or_advance(self):
        _,a = setup()
        for i,k in enumerate((200,None),1):
            self.assertTrue(a.begin(i,query(i)))
            self.assertTrue(a.finish(query(i),k,observed=k is not None))
        self.assertEqual(a.states,{1,2})
        self.assertTrue(a.begin(3,query(3)))
        self.assertTrue(a.finish(query(3),200,observed=True))
        self.assertEqual(a.states,{1,3})

    def test_exact_against_all_completions(self):
        doc,_ = setup()
        for series in product((200,404,None),repeat=4):
            a = Alignment(doc,'t','v')
            for i,k in enumerate(series,1):
                before = a.begin(i,query(i))
                active = a.finish(query(i),k,observed=k is not None)
                possible = set()
                for bits in product((200,404),repeat=series[:i].count(None)):
                    bits = iter(bits)
                    p = Prefix(doc,'t','v',flexible=True)
                    for j,v in enumerate(series[:i],1):
                        p.begin(j,query(j))
                        p.finish(query(j),v if v is not None else next(bits))
                    if p.live:
                        possible.add(p.index)
                self.assertEqual(a.states,possible)
                self.assertEqual(active,bool(possible))
                self.assertTrue(not active or before)

    def test_no_write_repeat(self):
        a = Alignment(Template('t','v',0,20,(('POST',0,200),)),'t','v')
        q = query(1)._replace(method='POST')
        self.assertTrue(a.begin(1,q))
        self.assertTrue(a.finish(q,None,observed=False))
        self.assertFalse(a.begin(2,q._replace(request='x')))

    def test_binding_and_lifetime(self):
        doc,a = setup()
        for s in (Alignment(doc,'other','v'),Alignment(doc,'t','other'),Alignment(None,'t','v')):
            self.assertFalse(s.begin(1,query(1)))
        self.assertFalse(a.begin(200,query(1)))
        _,a = setup()
        self.assertTrue(a.begin(1,query(1)))
        self.assertEqual(a.adjust(query(2),8),63)
        for mask in range(1,64):
            self.assertEqual(a.adjust(query(1),mask),mask|1)
        self.assertTrue(a.finish(query(1),None,observed=False))
        self.assertFalse(a.begin(2,query(1)))

    def test_bad_status_stops(self):
        for status,flag in ((None,True),(True,True),(200,False),(200,1),(500,True)):
            _,a = setup()
            self.assertTrue(a.begin(1,query(1)))
            self.assertFalse(a.finish(query(1),status,observed=flag))
            self.assertFalse(a.begin(2,query(2)))

    def test_stop_after_gap_or_interleaving(self):
        _,a = setup()
        self.assertTrue(a.begin(1,query(1)))
        self.assertFalse(a.begin(2,query(2)))
        self.assertFalse(a.finish(query(1),200,observed=True))
        _,a = setup()
        a.begin(1,query(1))
        a.finish(query(1),None,observed=False)
        self.assertFalse(a.begin(2,query(2)._replace(before='other')))
