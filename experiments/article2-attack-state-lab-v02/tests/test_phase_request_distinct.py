"""Direct equivalence to the full group, including receipt failure modes."""
from random import Random
import unittest
from unittest.mock import patch

from phase_request_distinct import DistinctStream
from phase_request_repair import Answer, Hint
from phase_request_streaming import PhaseStream, Link, Estimate
from test_phase_request_prepared_stream import create
from test_phase_request_recurrence import item
import test_phase_request_streaming as base


class Contract(base.StreamingTests):
    def setUp(self):
        mock = patch.object(base, 'create', lambda: create(DistinctStream))
        self.addCleanup(mock.stop)
        mock.start()


class DistinctTests(unittest.TestCase):
    def test_receipt_sealed_and_invalid(self):
        s = create(DistinctStream)
        _,events = base.run(s,10,'k','m')
        for e in events:
            self.assertTrue(s.receipt(e,verified=True))
        s.begin(20,200,(item(1,key='k'),item(2,key='m')),complete=True)
        for e in events:
            self.assertFalse(s.receipt(e,verified=True))
            self.assertFalse(s.receipt(e._replace(request=[]),verified=True))
            self.assertFalse(s.receipt(e._replace(request=None),verified=True))
        s.issue(21,{},trusted=True)
        self.assertEqual(s.prepared_batches,2)
        self.assertTrue(s.close((Link('1','k'),Link('2','m')),22,{},verified=True))
        self.assertEqual((s.counts['n'],s.counts['retained']),(2,2))

    def test_sharing_falls_back_and_duplicates_fail(self):
        s = create(DistinctStream)
        base.run(s,10,'a','a')
        self.assertEqual(s.prepared_batches,0)
        s.begin(20,200,(item(1),item(1,key='b')),complete=True)
        self.assertEqual(s.issue(21,{},trusted=True),(Estimate(),)*2)
        self.assertFalse(s.valid)

    def test_missing_and_repeated_issue(self):
        for issue in (False,True):
            s = create(DistinctStream)
            s.begin(10,100,(item(0),item(1,key='b')),complete=True)
            if issue:
                s.issue(11,{},trusted=True)
                self.assertEqual(s.issue(11,{},trusted=True),(Estimate(),)*2)
            self.assertFalse(s.close((Link('0','a'),Link('1','b')),12,{},verified=True))
            self.assertFalse(s.valid)

    def test_hidden_and_visible_reversed_or_foreign(self):
        for reverse in (False,True):
            for bad in (False,True):
                results = []
                for impl in (PhaseStream,DistinctStream):
                    s = create(impl)
                    for i,host in enumerate((1,2)):
                        s.begin(3*i,3*i,(item(i,host,6),),complete=True)
                        s.issue(3*i+1,{},trusted=False)
                        self.assertTrue(s.close((Link(str(i),'a'),),3*i+2,{},verified=True))
                    fields = (Hint('x','a','GET',2),item('y',key='b'))
                    links = (Link('x','a'),Link('y','b'))
                    if reverse:
                        fields,links = fields[::-1],links[::-1]
                    options = s.begin(10,10,fields,complete=True)
                    c = options[int(reverse)]
                    self.assertIsNotNone(c.question)
                    reply = Answer(c.question,True,14)
                    data = {'x':reply,'foreign':reply} if bad else {'x':reply}
                    out = s.issue(20,data,trusted=True)
                    self.assertEqual(out[int(reverse)].original,c.fallback if bad else c.yes)
                    data.clear()
                    self.assertTrue(s.close(links,23,{},verified=True))
                    results.append((options,out,s.counts))
                self.assertEqual(s.prepared_batches,1)
                self.assertEqual(*results)

    def test_mixed_groups_and_following_operations(self):
        rng = Random(219)
        streams = [create(impl) for impl in (DistinctStream,PhaseStream)]
        for t in range(10,1510,10):
            keys = rng.sample('abcdef',k=rng.randint(1,4))
            code = rng.choice([None,200,401,403])
            observed = [base.run(s,t,*keys,code=code) for s in streams]
            self.assertEqual(*observed)
            for e in observed[0][1]:
                if code and rng.randrange(3):
                    self.assertTrue(all(s.receipt(e,verified=True) for s in streams))
            self.assertEqual(streams[0].counts,streams[1].counts)
        self.assertGreater(streams[0].prepared_batches,0)
