import unittest

from test_phase_request_prepared_stream import create
from test_phase_request_streaming import run
from phase_request_routine_prefix import RoutinePrefixStream, signature, LIMIT


class PrefixTests(unittest.TestCase):
    def make(self, depth=1):
        book = [signature('GET',0,(('GET',403,0),)*depth)]
        return create(impl=lambda *a: RoutinePrefixStream(*a,routines=book))

    def test_long_history_is_not_a_suffix(self):
        for depth in (1,9):
            stream = self.make(depth)
            for i in range(1,14):
                _,(e,) = run(stream,10*i,'x')
                self.assertEqual(stream.matches[0].supported, i==depth+1)
                self.assertTrue(stream.receipt(e,verified=True))

    def test_gap_and_unavailable_receipt(self):
        for hidden in ('missing','tie','duplicate','wrong','renew'):
            stream = self.make()
            _,(e,) = run(stream,10,'k')
            if hidden!='missing':
                d = e._replace(arrived=200) if hidden=='tie' else e
                if hidden=='wrong':
                    d = e._replace(code=200)
                stream.receipt(d,verified=True)
                if hidden=='duplicate':
                    stream.receipt(e,verified=True)
            _,(n,) = run(stream,20,'k')
            self.assertEqual(stream.matches[0].supported,hidden=='renew')
            stream.receipt(n,verified=True)
            run(stream,30,'k')
            self.assertFalse(stream.matches[0].supported)
            _,(later,) = run(stream,LIMIT+40,'k')
            self.assertFalse(stream.matches[0].supported)
            stream.receipt(later,verified=True)
            run(stream,LIMIT+50,'k')
            self.assertTrue(stream.matches[0].supported)

    def test_rotation_and_concurrency(self):
        stream = self.make()
        _,(n,) = run(stream,10,'a',target=('x',))
        stream.receipt(n,verified=True)
        _,events = run(stream,20,'x','y')
        self.assertEqual([x.supported for x in stream.matches],[True,False])
        for e in events:
            stream.receipt(e,verified=True)
        _,events = run(stream,30,'y','y')
        self.assertFalse(any(x.supported for x in stream.matches))
        for e in events:
            stream.receipt(e,verified=True)
        run(stream,40,'y')
        self.assertFalse(stream.matches[0].supported)

    def test_no_service_literals(self):
        self.assertEqual(signature('POST',7,(('GET',200,7),)),
                         signature('POST',0,(('GET',200,0),)))
        self.assertNotEqual(signature('POST',7,(('GET',200,7),)),
                            signature('POST',0,(('GET',200,1),)))


if __name__=='__main__':
    unittest.main()
