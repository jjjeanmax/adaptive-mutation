"""Input separation, missing sources and exact clock boundaries."""
from io import BytesIO
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from live96 import Stream,ALL,STEP,DUE,at_receiver,parse,pack,serve,validate


def row(tick=4,task='a',events=None,final=False):
    return dict(session='s'*12,task=task*12,tick=tick,final=final,events=events or [],
                sources=dict(flow=True,http=True,auth=True))


def event(stamp):
    return dict(source='http',occurred_s=stamp,received_s=stamp,bytes=100,
                local_ref=[0,1],method='GET',status=200)


class Online(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = Stream()

    def test_isolation(self):
        a,b = 'u','v'
        first = self.engine.update(row(task=a))
        self.assertEqual(first['reason'],'pending')
        second = self.engine.update(row(task=b,final=True))
        self.assertEqual(second['reason'],'no_followup')
        self.assertEqual(second['possible'],list(ALL))
        third = self.engine.update(row(5,a,final=True))
        self.assertEqual(third['reason'],'uncertain')
        self.assertEqual(third['request_ns'],4*STEP)
        with self.assertRaises(ValueError):
            self.engine.update(row(task=b))

    def test_prohibited_fields(self):
        for k in ('phase','role','label','task_type','profile','mandate','truth','end_ns'):
            with self.assertRaises(ValueError):
                validate(dict(row(),**{k:'q0'}))
            with self.assertRaises(ValueError):
                validate(row(events=[dict(event(.1),**{k:'q0'})]))

    def test_early_event_and_pending_loss(self):
        engine = self.engine
        first = engine.update(row(task='e'))
        updated = row(5,'e',final=True)
        updated['sources']['http'] = False
        answer = engine.update(updated)
        self.assertEqual(answer['possible'],list(ALL))
        self.assertEqual(answer['reason'],'missing_source')
        self.assertEqual(answer['request_ns'],first['request_ns'])
        with self.assertRaises(ValueError):
            validate(dict(updated,events=[event(.21)]))

    def test_clock(self):
        validate(row(5,events=[event(.2)]))
        for events in ([event(.2)],[event(.15),event(.1)],[event(-1.)],
                       [dict(event(.15),occurred_s=.16)]):
            with self.assertRaises(ValueError):
                validate(row(events=events))
        with self.assertRaises(ValueError):
            validate(row(5,events=[event(.19)]))

    def test_expiry(self):
        response = dict(cut_ns=5*STEP,deadline_ns=4*STEP+DUE,possible=[3],reason='refreshed')
        self.assertEqual(at_receiver(response,4*STEP+DUE)['possible'],[3])
        self.assertEqual(at_receiver(response,4*STEP+DUE+1)['possible'],list(ALL))
        with self.assertRaises(ValueError):
            at_receiver(response,5*STEP-1)

    def test_reject_and_recover(self):
        invalid = [b'{}\n',b'{"tick":4,"tick":4}\n',b'bad\n',
                   pack(dict(row(),phase=1)),pack(row(5)),
                   pack(row(events=[dict(event(.1),local_ref=[True,0])]))]
        src = BytesIO(b''.join(invalid)+pack(row(final=True)))
        dest = BytesIO()
        serve(src,dest)
        replies = [parse(v) for v in dest.getvalue().splitlines()]
        self.assertEqual(len(replies),len(invalid)+1)
        for response in replies[:-1]:
            self.assertEqual(response,dict(reason='invalid_record',possible=list(ALL)))
        self.assertEqual(replies[-1]['reason'],'no_followup')

    def test_incomplete(self):
        with self.assertRaisesRegex(ValueError,'incomplete'):
            serve(BytesIO(pack(row())),BytesIO())


if __name__=='__main__':
    unittest.main()
