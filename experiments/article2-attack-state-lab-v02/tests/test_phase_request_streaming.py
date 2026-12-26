import unittest

from phase_request_streaming import PhaseStream, Estimate, LIMIT, Completed, Link
from test_phase_request_omission_ready import trained
from test_phase_request_prefix import get
from test_phase_request_prior_prefix import TABLE

SCOPE = ('s','task',1)


def create():
    return PhaseStream(SCOPE,{},TABLE,({},{}),*trained(True)[:3],(100,)*5)


def run(s, at, *keys, code=403, target=None):
    fields = tuple(get(f'{at}.{j}',k) for j,k in enumerate(keys))
    links = tuple(Link(f.query.request,k) for f,k in zip(fields,target or keys))
    status = {x.request:code for x in links} if code else {}
    s.begin(at,at*10,fields,complete=True)
    out = s.issue(at+1,{},trusted=True)
    if not s.close(links,at+2,status,verified=True):
        raise AssertionError('close failed')
    events = tuple(Completed(SCOPE,l.request,k,l.after,code,at*10+1)
                   for k,l in zip(keys,links))
    return out,events


class StreamingTests(unittest.TestCase):
    def test_bad_group_replies_and_retires(self):
        for fields,complete in [((get(0),get(0)),True),((get(0),get(1)),False),
                                ((None,None),True)]:
            s = create()
            self.assertEqual(len(s.begin(1,1,fields,complete=complete)),2)
            self.assertEqual(s.issue(2,{},trusted=True),(Estimate(),)*2)
            self.assertFalse(s.valid)

    def test_two_clocks_are_both_monotone(self):
        for tick,stamp in [(20,20),(10,110),(12,130)]:
            s = create()
            run(s,10,'a')
            s.begin(tick,stamp,(get(9),),complete=True)
            self.assertFalse(s.valid)
            self.assertEqual(s.issue(tick+1,{},trusted=True),(Estimate(),))

    def test_receiver_can_arrive_after_other_line(self):
        s = create()
        out,(record,) = run(s,10,'a',target=('x',))
        before = tuple(out[0])
        run(s,20,'b')
        self.assertEqual(s.counts['n'],0)
        self.assertTrue(s.receipt(record._replace(arrived=240),verified=True))
        items,_ = run(s,30,'x')
        self.assertTrue(items[0].support.failed)
        self.assertEqual(s.counts['retained'],1)
        self.assertEqual(before,tuple(out[0]))
        self.assertFalse(s.receipt(record,verified=True))

    def test_invalid_or_duplicate_observations(self):
        for patch in [dict(scope=('s','task',2)),dict(request='missing'),
                      dict(before='x'),dict(after='z'),dict(code=200),
                      dict(arrived=200),dict(arrived=201),dict(code=True),{}]:
            s = create()
            _,(record,) = run(s,10,'a')
            self.assertFalse(s.receipt(record,verified=False))
            s.receipt(record._replace(**patch),verified=True)
            if not patch:
                self.assertFalse(s.receipt(record,verified=True))
            result,_ = run(s,20,'a')
            self.assertFalse(result[0].support.failed)
            self.assertEqual(s.counts['retained'],0)

    def test_unknown_code_is_not_a_failure(self):
        s = create()
        _,(record,) = run(s,10,'a',code=None)
        s.receipt(record._replace(code=403),verified=True)
        self.assertFalse(run(s,20,'a')[0][0].support.failed)

    def test_parallel_records_and_rotation(self):
        s = create()
        _,items = run(s,10,'a','x','y',target=('x','z','y'))
        for event in reversed(items):
            self.assertTrue(s.receipt(event,verified=True))
        result,_ = run(s,20,'y','z')
        self.assertTrue(result[0].support.failed)
        self.assertFalse(result[1].support.failed)
        self.assertEqual(s.counts['retained'],3)

    def test_one_group_is_not_two(self):
        s = create()
        _,items = run(s,10,'a','a')
        for event in items:
            self.assertTrue(s.receipt(event,verified=True))
        result,(item,) = run(s,20,'a')
        self.assertTrue(result[0].support.protect)
        self.assertTrue(s.receipt(item,verified=True))
        self.assertFalse(run(s,30,'a')[0][0].support.protect)

    def test_missing_ack_never_revises_the_next_estimate(self):
        s = create()
        _,(item,) = run(s,10,'a')
        s.begin(20,200,(get('q'),),complete=True)
        self.assertFalse(s.receipt(item,verified=True))
        out, = s.issue(21,{},trusted=True)
        self.assertFalse(out.support.failed)

    def test_exact_gap(self):
        for extra in [0,1]:
            s = create()
            _,(record,) = run(s,10,'a')
            self.assertTrue(s.receipt(record,verified=True))
            self.assertEqual(run(s,10+LIMIT+extra,'a')[0][0].support.failed,extra==0)

    def test_bad_closure(self):
        for record in [Link('unrelated','x'),Link('r',''),None]:
            s = create()
            s.begin(10,100,(get('r'),),complete=True)
            s.issue(11,{},trusted=True)
            self.assertFalse(s.close((record,),12,{},verified=True))
            self.assertFalse(s.valid)


if __name__=='__main__':
    unittest.main()
