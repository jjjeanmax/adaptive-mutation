"""Synthetic consistency tests for the two-source holder. Never use as accuracy data."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import review240 as r
from test_review239 import binding, initial, second, close, event, end, OWNER
from guard240 import Session
from observe239 import model


def first_records(attempt='runA'):
    return [binding(token='a',at=2,issued=1,attempt=attempt),
            binding(op='accept',token='a',at=6,issued=4,attempt=attempt)]


def boot():
    s = Session('s',0,model(),original=True)
    for row in [*first_records(),*initial()]:
        s.feed(row)
    return s


def assigned(token='b',attempt='runA'):
    return [binding(token=token,attempt=attempt),
            binding(op='accept',issued=32,at=34,token=token,attempt=attempt)]


class InitialTests(unittest.TestCase):
    def test_receipt_not_purpose(self):
        reader = Session('s',0,model(),original=True)
        for msg in first_records():
            reader.feed(msg)
        out, = reader.feed(initial()[0])
        self.assertEqual((out['main'],out['binding'],out['attempt']),(63,'source','runA'))
        self.assertFalse(reader.active(OWNER,'a',12))

    def test_first_discrepancy_kept_with_or_without_second_log(self):
        for records in [first_records('runB'), first_records('runB')[:1],
                        first_records('runB')[1:]]:
            s = Session('s',0,model(),original=True)
            for row in [*records,*initial()]:
                s.feed(row)
            self.assertTrue(s.gap)
            self.assertEqual(s.diagnostics['ledger_mismatch'],1)
            self.assertEqual(s.conflicts,1)
            self.assertNotIn(('s','a'),s.valid_until)
            for msg in assigned():
                s.feed(msg)
            ans, = s.feed(second())
            self.assertEqual((ans['binding'],ans['main']),('absent',63))

    def test_disagree_missing_duplicate_and_late(self):
        a,b = assigned()
        for records,why in [([a],'absent'),([b],'absent'),([a,a,b],'conflict'),
                            ([a,dict(b,attempt='other')],'conflict'),
                            ([a,dict(b,method='POST')],'conflict'),
                            ([a,dict(b,issued=25)],'late'),
                            ([a,dict(b,at=40)],'late'),([dict(a,until=40),b],'late')]:
            s = boot()
            for row in records:
                s.feed(row)
            ans, = s.feed(second())
            self.assertEqual(ans['binding'],why)
            self.assertIsNone(ans['attempt'])
            self.assertFalse(s.active(OWNER,'b',45))
            if why!='absent':
                self.assertEqual(ans['main'],63)

    def test_replacement_does_not_inherit_history(self):
        s = boot()
        s.feed(end(22,21))
        for row in assigned(attempt='runB'):
            s.feed(row)
        ans, = s.feed(second())
        self.assertEqual((ans['attempt'],ans['main']),('runB',63))
        last = close()
        last['results'][0]['attempt']='runB'
        s.feed(last)
        self.assertFalse(s.gap)
        self.assertNotIn(OWNER,s.histories)

    def test_parallel_claims_and_end_without_next_call(self):
        s = boot()
        for row in sorted([*assigned(),*assigned('c')],key=lambda x:x['at']):
            s.feed(row)
        group = second()
        group['calls'].append(dict(group['calls'][0],token='c'))
        ans = s.feed(group)
        self.assertEqual(len(ans),2)
        for a in ans:
            self.assertEqual(a['main'],2)
            self.assertTrue(s.active(OWNER,a['token'],50))
        s.feed(end())
        for a in ans:
            self.assertFalse(s.active(OWNER,a['token'],61))
            self.assertEqual(s.valid_until['s',a['token']],51)

    def test_no_alias_created_during_group_can_resolve_it(self):
        s = boot()
        for row in sorted([*assigned(),*assigned('c')],key=lambda x:x['at']):
            s.feed(row)
        g = second()
        g['calls'].append(dict(g['calls'][0],token='c',before='new'))
        x,y = s.feed(g)
        self.assertEqual((x['main'],y['main'],y['binding']),(2,63,'source'))
        row = close()
        row['results'][0]['after'] = 'new'
        row['results'].append(dict(row['results'][0],token='c',before='new',after='final'))
        s.feed(row)
        self.assertEqual(set(s.closed_owner),{'final'})
        self.assertEqual(y['main'],63)

    def test_end_without_attempt_is_separate(self):
        s = boot()
        s.feed(dict(end(),task='alien'))
        self.assertEqual(s.diagnostics['unmatched_end'],1)
        self.assertEqual(s.diagnostics['matched_end'],0)

    def test_drop_late_and_unavailable(self):
        s = boot()
        s.feed(event('gap',25))
        for row in assigned():
            s.feed(row)
        ans, = s.feed(second())
        self.assertEqual((ans['binding'],ans['main']),('absent',63))
        self.assertFalse(s.active(OWNER,'b',43))

    def test_strict_clock_uncertainty(self):
        s = Session('s',1,model(),original=True)
        for row in first_records():
            s.feed(row)
        first = initial()[0]
        self.assertEqual(s.feed(first)[0]['binding'],'source')
        s.feed(initial()[1])
        a,b = assigned()
        s.feed(a)
        s.feed(dict(b,at=38))
        self.assertEqual(s.feed(second())[0]['binding'],'late')

    def test_partial_and_future_information(self):
        s = boot()
        with self.assertRaises(ValueError):
            s.feed(dict(assigned()[0],phase=0))
        data = [*first_records(),initial()[0]]
        out = BytesIO()
        with self.assertRaises(ValueError):
            r.capture(map(r.pack,data),out,'original',0,'0'*64)
        self.assertEqual(r.unpack(out.getvalue())['binding'],'source')


class HolderTest(unittest.TestCase):
    def test_two_process_review(self):
        with TemporaryDirectory() as d:
            plan,inp,out,seal,ref,use = [Path(d)/x for x in ('p','in','out','s','r','u')]
            pin = lambda p:r.digest(p.read_bytes())
            plan.write_bytes(r.pack(dict(profile=r.profile(),clock='original',uncertainty_ns=0,pairs=[])))
            inp.write_bytes(b''.join(map(r.pack,[*first_records(),*initial(),*assigned(),second(),end(),close()])))
            with inp.open('rb') as f, out.open('xb') as g:
                seal_pin = r.observe(f,g,seal,'original',0,pin(plan))
            task = dict(session='s',task='task0',version=1)
            interval = dict(task,phase=1,case='i',autonomous=True,begin=0,end=100)
            ops = [dict(task,token=k,object='obj',at=t,end=t+8,attempt='runA',method='GET',service=0)
                   for k,t in [('a',10),('b',40)]]
            ref.write_bytes(r.pack(dict(intervals=[interval],operations=ops,
                                        starts=[dict(task,attempt='runA',begin=1,end=51)])))
            use.write_bytes(r.pack([dict(session='s',token='b',main=2,received=43,used=46)]))
            args = plan,pin(plan),seal,seal_pin,inp,out,ref,pin(ref),use,pin(use)
            score = r.review(*args)
            self.assertEqual(score['capture']['sources']['two_records'],2)
            self.assertEqual(score['first_attempts']['timely_linked_right'],0)
            self.assertEqual(score['autonomous_phases']['q1']['timely_linked_right'],1)
            self.assertIsNone(score['autonomous_thresholds_met'])
            self.assertIsNone(score['corporate_validation'])
            self.assertNotIn('task0',str(score))
            for path in (plan,inp,out,seal,ref,use):
                data = path.read_bytes()
                path.write_bytes(data+b' ')
                with self.assertRaises(ValueError):
                    r.review(*args)
                path.write_bytes(data)
