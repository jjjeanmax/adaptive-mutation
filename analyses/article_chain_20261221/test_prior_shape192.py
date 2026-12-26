import unittest

import predict192 as replay
from phase_request_prior_shape import (History, Call, Closed, form, refine, train,
                                      calibrate, votes, descriptions, VIEWS)


def c(code='a', session='s', method='GET', visible=True):
    return Call(code,session,method,visible)


def end(code='a', session='s', status=200, shape=(1,0)):
    return Closed(code,session,status,shape)


class PriorHistory(unittest.TestCase):
    def test_structure_only(self):
        for path in ('/a/12','/z/9/?x=secret','///x//1#y'):
            self.assertEqual(form(path), (2,1))
        self.assertEqual(form('/'),(0,0))
        self.assertEqual(form('/a/123z'),(2,0))
        self.assertEqual(form('/?fake/3'),(0,0))
        with self.assertRaises(ValueError):
            form('unbound')

    def test_changes_are_visible_only_later(self):
        h = History()
        self.assertEqual(h.begin(0,(c(),)),(('GET',()),))
        with self.assertRaises(ValueError):
            h.begin(0,(c('b'),))
        h.close((end(session='u'),))
        self.assertEqual(h.begin(2,(c('b','u'),c('d','x'))),
                         (('GET',(('GET',200,(1,0)),)),('GET',())))
        h.close((end('d','x',201),end('b','u',204)))
        with self.assertRaises(ValueError):
            h.begin(3,(c('e','s'),))

    def test_ambiguous_continuation_is_not_ordered(self):
        for order in ((0,1),(1,0)):
            h = History()
            h.begin(1,(c(),c('b')))
            records = (end(session='t'),end('b','s',404))
            h.close(tuple(records[i] for i in order))
            self.assertEqual(h.begin(2,(c('d','t'),)),(('GET',()),))
        h = History()
        h.begin(2,(c(),c('b','t')))
        h.close((end(session='t'),end('b','u')))
        self.assertEqual(h.begin(3,(c('d','u'),)),(('GET',()),))

    def test_reject_broken_lineage(self):
        for links in ((end(),), (end(),end()), (end(session='t'),end('b')),
                      (end(session='z'),end('b','z'))):
            h = History()
            h.begin(2,(c(),c('b','t')))
            with self.assertRaises(ValueError):
                h.close(links)

    def test_gap_and_parallel_isolation(self):
        h = History()
        h.begin(0,(c(),c('b','t')))
        h.close((end(),end('b','t')))
        self.assertEqual(h.begin(1,(c('d',visible=False),)),(('GET',()),))
        h.close((Closed('d','s',None,None),))
        self.assertEqual(h.begin(2,(c('e'),c('f','t'))),
                         (('GET',()),('GET',(('GET',200,(1,0)),))))

    def test_no_current_data(self):
        class Future:
            def __getitem__(self, _):
                raise AssertionError('read before publication')
        raw = [(1,('k','s',Future(),'GET'),('s',200))]
        stream = replay.contexts(raw,[False])
        self.assertEqual(next(stream),('GET',()))
        stream.close()

    def test_visible_paths_in_past_only(self):
        raw = [(i,(str(i),'s',(0,'/abcdef/6'),'GET'),('s',200)) for i in range(6)]
        a = list(replay.contexts(raw, [False]*6))
        self.assertEqual([len(s) for _,s in a], [0,1,2,3,3,3])
        self.assertEqual(a[-1][1][-1],('GET',200,(2,1)))
        raw[4] = (4,('4','s',(0,'/'),'GET'),('s',201))
        b = list(replay.contexts(raw, [False]*6))
        self.assertEqual(a[:-1],b[:-1])
        self.assertNotEqual(a[-1],b[-1])


class Projection(unittest.TestCase):
    def setUp(self):
        self.x = ('POST',(('GET',200,(1,0)),))
        self.table = train((self.x,2,i%3) for i in range(10))

    def test_minimum_and_tie(self):
        self.assertFalse(train((self.x,1,i%3) for i in range(9)))
        self.assertFalse(train((self.x,1,i%2) for i in range(10)))
        tied = train((self.x,i%2,i%3) for i in range(10))
        self.assertEqual(tuple(votes(tied,self.x)),((0,-1),)*4)

    def test_no_extra_exclusion_from_missing_context(self):
        for m in range(1,64):
            self.assertEqual(refine(self.table,(50,)*4,('POST',()),m),(m,)*4)
            want = 4 if 1 < m.bit_count() < 6 and m & 4 else m
            self.assertEqual(refine(self.table,(100,)*4,self.x,m),(want,)*4)
            self.assertEqual(refine(self.table,(101,)*4,self.x,m),(m,)*4)

    def test_shape_ablation(self):
        changed = ('POST',(('GET',200,(1,1)),))
        self.assertEqual(refine(self.table,(90,)*4,changed,7),(4,4,7,7))
        self.assertEqual(refine(self.table,(90,)*4,('POST',(('GET',404,(1,0)),)),7),
                         (4,7,4,7))

    def test_calibration(self):
        self.assertEqual(calibrate(self.table, [(self.x,i,0) for i in range(6)]),(101,)*4)
        only = [(('GET',()), i, 0) for i in range(6)]
        self.assertEqual(calibrate(self.table,only),(50,)*4)
        with self.assertRaises(ValueError):
            calibrate(self.table,only[1:])


if __name__ == '__main__':
    unittest.main()
