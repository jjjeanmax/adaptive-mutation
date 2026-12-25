"""Check direct-key transport with the real frozen monitor and synthetic histories."""
import json
import unittest

from prepare129 import HERE
from score129b import window
from document129 import current, Document
from version129 import guard, witnessed, perturb
from test_projection129 import submit
from phase_approval_scope import Ledger, Observation, Binding, ScopedConsumer, Basis
from phase_invocation_stream import Invocation, CallStream, CallConsumer
from phase_monitor import STEP, ALL


def load(file):
    return json.loads((HERE/file).read_bytes())


class Scoping(unittest.TestCase):
    def test_interleaved_fitted_model(self):
        stream=CallStream()
        calls=[]
        for i,k in enumerate(('a','b')):
            doc=Document('s'*12,k*12,'same-resource')
            call=Invocation(*doc[:2],1,str(i)*12)
            orig=CallConsumer(*doc[:2])
            bound=ScopedConsumer(*doc[:2])
            l=Ledger(doc)
            l.advance(doc,1,(('submit',k+'1'),),complete=True)
            l.advance(doc,2,(('approve',k+'2'),),complete=True)
            b=Binding(call,Basis(doc,k+'1',k+'2',2),10)
            bound.begin(call,10,10,l,doc,complete=True)
            orig.begin(call,10,10)
            stream.begin(call)
            calls.append((call,orig,bound,b))
        specific=0
        for tick in range(4,45):
            for i,(call,orig,bound,owner) in enumerate(calls):
                now=10+tick*STEP
                t=tick*STEP-10
                events=[dict(source='http',occurred_ns=t,received_ns=t,
                             status=200,method='GET',bytes=123)]
                # The HTTP-only prefix has no live singleton on this trace.
                # Add a synthetic, benign sensor observation to exercise both branches.
                if tick>=20:
                    events.append(dict(source='auth',occurred_ns=t,received_ns=t,success=True))
                row=dict(session=call.session,task=call.task,tick=tick,final=tick==44,
                         sources=dict(flow=True,auth=True,http=True),events=events)
                msg=stream.update(call,row)
                self.assertTrue(orig.receive(msg,now))
                self.assertTrue(bound.receive(msg,now))
                expected=orig.current(call,now)
                snapshot=Observation(owner if i==0 else calls[0][3],now)
                v=bound.current(call,now,snapshot,complete=True)
                self.assertEqual(v.observed,expected.possible)
                self.assertEqual(v.attributed,expected.possible if i==0 else ALL)
                if i and len(v.observed)==1:
                    specific+=1
        self.assertGreater(specific,0)

    def test_version_reorder_does_not_invent_new_submission(self):
        d=Document('parent','task','resource')
        history=[(1,'submit','s1'),(20,'reject','r'),(23,'submit','s23'),(25,'approve','g')]
        delayed=perturb(history,10,'revisions')
        early=current(d,delayed,26)
        self.assertEqual(early,('s1','g'))
        events=[submit(1),submit(23)]
        copies={e.ref:('parent',e) for e in events}
        self.assertIsNone(guard(early,witnessed(d,events,copies,26,0)))
        self.assertEqual(guard(early,witnessed(d,events,copies,26,10)),early)
        self.assertIsNone(current(d,history,26,drop='s23',detect=True))

    def test_clocks_and_counts(self):
        d=load('result129b.json')
        self.assertEqual(window(),d['clock'])
        self.assertEqual(load('direct129.json'),d['stamp'])
        for row in d['groups'].values():
            self.assertEqual(row['total'],row['matched']+row.get('unknown',0))
        self.assertEqual(d['groups']['all']['cross_checked'],d['groups']['on_parent']['matched'])
        self.assertEqual(d['groups']['all']['matched'],d['groups']['on_parent']['matched']+
                         d['groups']['outside']['matched'])
        for k in ('silent','reported'):
            from collections import Counter
            self.assertEqual(sum((Counter(d['losses'][k+'_'+op]) for op in ('submit','approve','reject')),Counter()),
                             d['losses'][k+'_all'])

    def test_lag_counts(self):
        d=load('version129_result.json')
        self.assertEqual(len(d),90)
        for k,row in d.items():
            self.assertEqual(row['total'],8173)
            self.assertEqual(row['total'],sum(row.get(l,0) for l in ['matched','wrong','unresolved','unknown']))
            base=d[k.replace('_current_','_base_').replace('_shared_','_base_')]
            for label in ('matched','wrong'):
                self.assertLessEqual(row.get(label,0),base.get(label,0))
        self.assertEqual(d['reorder_current_revisions_86400'].get('wrong',0),0)
        self.assertEqual(d['reorder_shared_revisions_86400']['wrong'],8)
