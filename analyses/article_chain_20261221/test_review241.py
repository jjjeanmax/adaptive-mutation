"""Synthetic edge cases for independently registered numerical workers."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import review241 as r
from observe241 import Session, GAP
from test_review239 import event, initial, second, close, binding, end, OWNER
from test_review240 import assigned, first_records


def seat(at=0, **kw):
    d = event('seat',at,slot='worker',generation=1,task='task0',version=1,
              attempt='runA',issued=at,until=10**9)
    d.update(kw)
    return d


def work(**kw):
    d = event('work',35,slot='worker',generation=1,issued=33,until=10**9,
              token='b',method='GET',service=0,kind=2,before='k')
    d.update(kw)
    return d


def first():
    return [seat(),*first_records(),work(token='a',before='i',at=7,issued=5),*initial()]


def boot():
    s = Session('s',0,r.model(),original=True)
    for record in first():
        s.feed(record)
    return s


def evaluate(s,*events):
    for row in events:
        s.feed(row)
    result, = s.feed(second())
    return result


class Seats(unittest.TestCase):
    def test_loss_of_intake_and_copy_are_different(self):
        full = evaluate(boot(),*assigned(),work())
        self.assertEqual(full['binding'],'source')
        self.assertEqual(full['main'],2)
        s = boot()
        self.assertEqual(full,evaluate(s,binding(),work()))
        self.assertEqual(s.diagnostics['work_recovered'],1)
        self.assertTrue(s.active(OWNER,'b',41))
        for group in (assigned(),[work()],[assigned()[1],work()],[]):
            s = boot()
            self.assertEqual(evaluate(s,*group)['binding'],'absent')
            self.assertFalse(s.active(OWNER,'b',41))

    def test_new_generation_invalidates_before_next_request(self):
        s = boot()
        evaluate(s,binding(),work())
        self.assertTrue(s.active(OWNER,'b',42))
        s.feed(seat(47,issued=44,attempt='other',generation=2))
        self.assertFalse(s.active(OWNER,'b',48))
        self.assertEqual(s.valid_until['s','b'],44)
        s.feed(close())
        self.assertFalse(s.gap)

    def test_wrong_owner_and_stale_generation(self):
        s = boot()
        s.feed(seat(24,slot='second',attempt='other'))
        out = evaluate(s,*assigned(),work(slot='second'))
        self.assertEqual((out['binding'],out['main']),('conflict',63))
        s = boot()
        s.feed(seat(24,generation=2,attempt='other'))
        out = evaluate(s,binding(attempt='other'),work())
        self.assertEqual(out['binding'],'conflict')
        self.assertFalse(s.active(('task0',1,'other'),'b',42))

    def test_uncertainty_never_overrides_conflict(self):
        a,b = assigned()
        for marks in ([a,dict(b,attempt='other'),work()],[a,work(),work()],
                      [a,work(before='old')],[a,work(kind=4)],[a,work(generation=2)]):
            s = boot()
            out = evaluate(s,*marks)
            self.assertEqual((out['binding'],out['main'],out['task']),('conflict',63,None))

    def test_end_and_late(self):
        s = boot()
        s.feed(end(24,22))
        self.assertEqual(evaluate(s,binding(),work())['binding'],'ended')
        for w in [work(at=40),work(until=40),work(issued=25)]:
            self.assertEqual(evaluate(boot(),binding(),w)['binding'],'late')
        s = boot()
        evaluate(s,binding(until=10**9),work())
        self.assertEqual(s.valid_until['s','b'],25+GAP)
        self.assertFalse(s.active(OWNER,'b',25+GAP))

    def test_bad_rows_are_not_partially_accepted(self):
        for row in [seat(21),seat(24,slot='other'),seat(25,generation=True),
                    seat(27,issued=0,generation=2),work(phase=0),work(token='a')]:
            s = boot()
            with self.assertRaises((ValueError,TypeError)):
                s.feed(row)
            self.assertTrue(s.failed)

    def test_common_fault_accounted_after_close(self):
        s = boot()
        out = evaluate(s,*assigned(),work())
        self.assertEqual(out['binding'],'source')
        actual = close()
        actual['results'][0]['attempt']='other'
        s.feed(actual)
        self.assertEqual((s.conflicts,s.gap),(1,True))
        self.assertNotIn(('s','b'),s.valid_until)
        self.assertFalse(s.active(OWNER,'b',71))


class Holder(unittest.TestCase):
    def test_source_disconnected_after_output(self):
        data = first()+[binding(),work(),second(),end(),close()]
        with TemporaryDirectory() as d:
            plan,inp,out,seal,ref,use = [Path(d)/x for x in ('p','in','out','s','r','u')]
            pin = lambda p:r.digest(p.read_bytes())
            plan.write_bytes(r.pack(dict(profile=r.profile(),clock='original',uncertainty_ns=0,pairs=[])))
            inp.write_bytes(b''.join(map(r.pack,data)))
            with inp.open('rb') as f, out.open('xb') as g:
                seal_pin = r.observe(f,g,seal,'original',0,pin(plan))
            task = dict(session='s',task='task0',version=1)
            interval = dict(task,phase=1,case='i',autonomous=True,begin=0,end=100)
            ops = [dict(task,token=k,object='obj',at=t,end=t+12,attempt='runA',method='GET',service=0)
                   for k,t in [('a',3),('b',31)]]
            ops[1]['end'] = 49
            ref.write_bytes(r.pack(dict(intervals=[interval],operations=ops,
                                        starts=[dict(task,attempt='runA',begin=1,end=51)])))
            app = dict(task,token='b',attempt='runA',main=2,emitted=41,received=43,used=46)
            def score(**changes):
                use.write_bytes(r.pack([dict(app,**changes)]))
                return r.review(plan,pin(plan),seal,seal_pin,inp,out,ref,pin(ref),use,pin(use))
            good = score()
            self.assertEqual(good['capture']['sources']['work_recovered'],1)
            self.assertEqual(good['first_attempts']['timely_linked_right'],0)
            self.assertEqual(good['autonomous_phases']['q1']['timely_linked_right'],1)
            self.assertIsNone(good['corporate_validation'])
            for changes in (dict(attempt='b'),dict(emitted=40),dict(used=49)):
                self.assertEqual(score(**changes)['chronology']['total']['admitted'],0)
            out.write_bytes(out.read_bytes()+b' ')
            with self.assertRaises(ValueError):
                score()

    def test_unmatched_worker_record_in_receipt(self):
        source = BytesIO(b''.join(map(r.pack,first()+[work()])))
        seal,_=r.capture(source,BytesIO(),'replay',0,'0'*64)
        self.assertEqual(r.unpack(seal)['unused_markers'],1)
