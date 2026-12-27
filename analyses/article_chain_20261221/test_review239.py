"""Private, synthetic-only checks for the offline profile."""
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import review239 as r
from observe239 import Session, model


OWNER = ('task0',1,'runA')


def event(op,at,**more):
    return dict(op=op,session='s',at=at,**more)


def call(token,before,at):
    return dict(token=token,before=before,available=at,method='GET',service=0,kind=2)


def binding(**kwargs):
    row = event('bind',30,token='b',task='task0',version=1,attempt='runA',
                issued=25,until=85,method='GET',service=0)
    row.update(kwargs)
    return row


def close(token='b',before='k',at=70):
    return event('close',at,results=[dict(token=token,before=before,after='k',status=200,
                witness=None,joined=False,task='task0',version=1,attempt='runA')])


def initial():
    return [event('issue',10,calls=[call('a','i',5)],receipts=[],change=None),
            close('a','i',20)]


def second():
    return event('issue',40,calls=[call('b','k',36)],
                 receipts=[dict(token='a',after='k',available=22)],change=None)


def boot():
    s = Session('s',1,model(),original=True)
    for row in initial():
        s.feed(row)
    return s


def end(at=60,ended=51):
    return event('end',at,task='task0',version=1,attempt='runA',ended=ended)


class SourceTests(unittest.TestCase):
    def test_explicit_end_before_another_request(self):
        s = boot()
        s.feed(binding())
        answer, = s.feed(second())
        self.assertEqual(answer['binding'],'source')
        self.assertFalse(s.active(OWNER,'b',42))
        self.assertTrue(s.active(OWNER,'b',43))
        self.assertFalse(s.active(('task0',1,'runB'),'b',44))
        self.assertFalse(s.active(('task0',True,'runA'),'b',44))
        self.assertTrue(s.active(OWNER,'b',55))
        s.feed(end())
        self.assertFalse(s.active(OWNER,'b',60))
        s.feed(close())
        self.assertEqual(s.valid_until[('s','b')],51)
        self.assertEqual(answer['binding'],'source')

    def test_binding_clock_and_attempt(self):
        for updates,reason in [({'at':38},'late'),({'until':42},'late'),
                               ({'method':'POST'},'conflict'),({'service':1},'conflict'),
                               ({'attempt':'runB'},'conflict'),({'version':2},'absent')]:
            s = boot()
            s.feed(binding(**updates))
            ans, = s.feed(second())
            self.assertEqual(ans['binding'],reason)
            self.assertIsNone(ans['task'])
            if reason!='absent':
                self.assertEqual(ans['main'],63)
            self.assertFalse(s.active(OWNER,'b',43))

    def test_unnoticed_loss_expires_even_without_next_message(self):
        s = boot()
        s.feed(binding())
        s.feed(second())
        self.assertTrue(s.active(OWNER,'b',82))
        self.assertFalse(s.active(OWNER,'b',83))
        self.assertFalse(s.active(OWNER,'b',80))

    def test_mismatch_and_absent_close_revoke(self):
        for identity in [('task0',1,'runB'),('task1',1,'runA'),(None,None,None)]:
            s = boot()
            s.feed(binding())
            s.feed(second())
            row = close()
            row['results'][0].update(zip(('task','version','attempt'),identity))
            s.feed(row)
            self.assertTrue(s.gap)
            self.assertEqual(s.conflicts,1)
            self.assertFalse(s.valid_until)
            action = event('issue',90,calls=[call('c','k',85)],receipts=[],change=None)
            self.assertEqual(s.feed(action)[0]['main'],63)

    def test_end_discards_later_bind_and_duplicate_is_conflict(self):
        for final,state in [(end(33,31),'ended'),(binding(),'conflict')]:
            s = boot()
            s.feed(binding())
            s.feed(final)
            result, = s.feed(second())
            self.assertEqual(result['binding'],state)
            self.assertEqual(result['main'],63)
            self.assertFalse(s.current)

    def test_receipt_must_be_unique_and_bound(self):
        for extra in [dict(token='a',after='k',available=23),
                      dict(token='a',after='other',available=23),
                      dict(token='b',after='k',available=23)]:
            row = second()
            row['receipts'].append(extra)
            with self.assertRaises(ValueError):
                boot().feed(row)
        s = boot()
        s.feed(binding())
        q = second()
        q['receipts'].clear()
        result, = s.feed(q)
        self.assertEqual(result['binding'],'conflict')
        self.assertFalse(s.current)

    def test_reject_reference_and_current_result(self):
        for name,value in [('phase',1),('role','regular'),('status',200),('task','t')]:
            x = second()
            x['calls'][0][name] = value
            with self.assertRaises(ValueError):
                boot().feed(x)

    def test_lost_group_and_ambiguous_clock_keep_all_phases(self):
        for mode in ('gap','uncertain'):
            s = boot()
            q = second()
            if mode=='gap':
                s.feed(event('gap',25))
            else:
                q['calls'][0]['available']=38
            s.feed(binding())
            result, = s.feed(q)
            self.assertEqual((result['binding'],result['main']),('absent',63))

    def test_close_cannot_rewrite_output(self):
        answers = []
        for status in (200,400,None):
            s = boot()
            s.feed(binding())
            answers += s.feed(second())
            row = close()
            row['results'][0]['status'] = status
            s.feed(row)
        self.assertEqual(answers[1:],answers[:1]*2)


class ProcessTests(unittest.TestCase):
    def test_input_framing(self):
        with self.assertRaises(ValueError):
            r.unpack(b'{"at":1,"at":2}')
        with self.assertRaises(ValueError):
            r.unpack(b'{"main":NaN}')
        with self.assertRaises(ValueError):
            r.capture([r.pack(initial()[0])],BytesIO(),'replay',0,'0'*64)

    def test_issue_flushes_before_reading_result(self):
        sink = BytesIO()
        def source():
            first,last = initial()
            yield r.pack(first)
            self.assertTrue(sink.getvalue())
            yield r.pack(last)
        r.capture(source(),sink,'original',1,'0'*64)

    def test_replay_with_separate_frozen_labels(self):
        for clock in ('original','replay'):
            with TemporaryDirectory() as work:
                plan,ptr,obs,ans,ref,app = [Path(work)/name for name in
                                           ('plan','seal','input','answers','truth','uses')]
                plan.write_bytes(r.pack(dict(clock=clock,profile=r.profile(),uncertainty_ns=1,pairs=[])))
                plan_pin = r.digest(plan.read_bytes())
                obs.write_bytes(b''.join(map(r.pack, [*initial(),binding(),second(),end(),close()])))
                with obs.open('rb') as f,ans.open('xb') as g:
                    seal = r.observe(f,g,ptr,clock,1,plan_pin)
                result = [r.unpack(line) for line in ans.read_bytes().splitlines()]
                self.assertEqual([x['binding'] for x in result],['absent','source'])
                task = dict(session='s',task='task0',version=1)
                interval = dict(**task,begin=0,end=100,phase=0,case=None,autonomous=False)
                ops = [dict(**task,attempt='runA',token=k,method='GET',service=0,
                            object='o',at=t,end=t+20) for k,t in [('a',10),('b',40)]]
                ref.write_bytes(r.pack(dict(intervals=[interval],operations=ops)))
                rows = [dict(session='s',token='b',main=result[1]['main'],received=44,used=49)]
                app.write_bytes(r.pack(rows if clock=='original' else []))
                args = (plan,plan_pin,ptr,seal,obs,ans,ref,r.digest(ref.read_bytes()),
                        app,r.digest(app.read_bytes()))
                out = r.review(*args)
                self.assertTrue(out['reproduced'])
                self.assertEqual(out['total']['n'],2)
                self.assertEqual(out['total']['binding_deadline_unproven'],
                                 1 if clock=='original' else None)
                self.assertIsNone(out['readiness'])
                self.assertIsNone(out['corporate_validation'])
                self.assertNotIn('task0',str(out))
                for target in (obs,ans,ref,app,ptr,plan):
                    data = target.read_bytes()
                    target.write_bytes(data+b' ')
                    with self.assertRaises(ValueError):
                        r.review(*args)
                    target.write_bytes(data)


if __name__=='__main__':
    unittest.main()
