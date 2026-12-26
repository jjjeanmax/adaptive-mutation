"""Cross-check before issue, after issue, and after the authoritative close."""
import unittest
from unittest.mock import patch
from random import Random

from phase_request_prepared_stream import PreparedStream, Estimate, Intake, Hint, LIMIT
from phase_request_streaming import PhaseStream, Link, Completed
from phase_request_history import Query
from test_phase_request_omission_ready import trained
from test_phase_request_prior_prefix import TABLE
from test_phase_request_prefix import get
import test_phase_request_streaming as base


def create(impl=PreparedStream,scope=base.SCOPE):
    return impl(scope,{},TABLE,({},{}),*trained(True)[:3],(100,)*5)


class SameContract(base.StreamingTests):
    def setUp(self):
        mock = patch.object(base,'create',create)
        self.addCleanup(mock.stop)
        mock.start()


class PreparedTests(unittest.TestCase):
    def test_interrupted_and_foreign_receipts(self):
        ref,trial = create(PhaseStream),create()
        for s in (ref,trial):
            _,(event,) = base.run(s,10,'k')
            self.assertFalse(s.receipt(event._replace(scope=('s','task',2)),verified=True))
            self.assertTrue(s.receipt(event,verified=True))
            s.begin(20,200,(get('two','k'),),complete=True)
            self.assertEqual(s.counts['retained'],1)
            self.assertFalse(s.receipt(event,verified=True))
        self.assertEqual(ref.issue(21,{},trusted=True),trial.issue(21,{},trusted=True))
        self.assertEqual(ref.counts,trial.counts)
        self.assertEqual(trial.prepared_calls,2)
        self.assertFalse(trial.close((),22,{},verified=True))
        self.assertFalse(trial.valid)
        self.assertEqual(ref.counts,trial.counts)

    def test_retired_names_and_duplicate_ids(self):
        for rid,name in [('10.0','b'),('x','a')]:
            s = create()
            base.run(s,10,'a',target=('b',))
            s.begin(20,200,(get(rid,name),),complete=True)
            self.assertEqual(s.issue(21,{},trusted=True),(Estimate(),))
            self.assertFalse(s.valid)

    def test_clock_cutoff_and_reopening(self):
        for how in ('same','bool','again','twice'):
            s = create()
            s.begin(1,1,(get('new'),),complete=True)
            if how=='again':
                s.begin(2,2,(get('next'),),complete=True)
            if how=='twice':
                s.issue(2,{},trusted=True)
            cutoff = {'same':1,'bool':True}.get(how,3)
            self.assertEqual(s.issue(cutoff,{},trusted=True),(Estimate(),))
            self.assertFalse(s.valid)

    def test_mixed_groups(self):
        rng = Random(209)
        ref,trial = create(PhaseStream),create()
        names = ['a','b','c']
        at = 0
        for i in range(150):
            at += rng.choice([10]*8+[LIMIT,LIMIT+1])
            n = 2 if i%7==3 else 1
            fields,links,codes,events = [],[],{},[]
            for pos in range(n):
                index = (i+pos)%3
                before = names[index]
                rid = str(i*2+pos)
                after = 'line.'+rid if rng.randrange(7)==0 else before
                names[index] = after
                m,service = rng.choice(['GET','POST']),rng.randrange(3)
                f = Intake(Query(rid,before,rng.randrange(4),m),service)
                if i%11==4:
                    f = Hint(rid,before,m,service)
                fields.append(f)
                links.append(Link(rid,after))
                if i%9:
                    codes[rid] = rng.choice([200,401,404])
                    events.append(Completed(base.SCOPE,rid,before,after,codes[rid],at+1))
            self.assertEqual(ref.begin(at,at,tuple(fields),complete=True),
                             trial.begin(at,at,tuple(fields),complete=True))
            self.assertEqual(ref.counts,trial.counts)
            self.assertEqual(ref.issue(at+1,{},trusted=False),trial.issue(at+1,{},trusted=False))
            for s in (ref,trial):
                self.assertTrue(s.close(tuple(links),at+2,codes,verified=True))
                for event in events:
                    self.assertTrue(s.receipt(event,verified=True))
                    if i%13==0:
                        self.assertFalse(s.receipt(event,verified=True))
            self.assertEqual(ref.counts,trial.counts)
        self.assertGreater(trial.prepared_calls,60)
        self.assertLess(trial.prepared_calls,150)
