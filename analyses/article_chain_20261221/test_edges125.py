from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import edge125 as source
import score_edges125 as score
from verify_edges125 import verify


def node(cid, parent='', start=0, duration=5, kind='CHILD_OF', marks=None):
    ref = dict(traceID='t',spanID=parent,refType=kind)
    return dict(traceID='t',spanID=cid,processID='p',operationName='o',
                startTime=start,duration=duration,references=[ref] if parent else [],
                tags=[dict(key=k,value=v) for k,v in (marks or {}).items()])


def trace(*nodes):
    return dict(traceID='t',spans=list(nodes),processes={'p':dict(serviceName='s')})


class Attribution(unittest.TestCase):
    def test_duplicates(self):
        a,b = node('a'),node('b','a')
        b['references'] *= 2
        old,lost = source.edges(trace(a,b),initial=True)
        self.assertEqual(list(old),['b'])
        b['references'].append(dict(traceID='t',spanID='c',refType='CHILD_OF'))
        self.assertEqual(source.edges(trace(a,b),initial=True)[1]['several'],1)
        self.assertFalse(source.edges(trace(a,a,node('b','a')),initial=True)[0])
        self.assertFalse(source.edges(trace(a,node('b','b')),initial=True)[0])

    def test_inputs(self):
        a,b = node('a'),node('b','a')
        c = node('c','a',kind='FOLLOWS_FROM',
                 marks={'crisp.original_parent':'b','crisp.original_ref_type':'CHILD_OF'})
        t=trace(a,b,c)
        old,_ = source.edges(t,initial=True)
        updated,_ = source.edges(t,initial=False)
        self.assertEqual(old['c'].parent,'b')
        self.assertEqual(old['c'].kind,'CHILD_OF')
        self.assertEqual(updated['c'].parent,'a')
        self.assertEqual(updated['c'].kind,'FOLLOWS_FROM')
        expected=source.predict(t,(None,frozenset(),frozenset()))
        c['duration']=15
        c['tags'].append(dict(key='error',value=True))
        self.assertEqual(source.predict(t,(None,frozenset(),frozenset())),expected)

    def test_edges(self):
        t = trace(node('p'),node('a','p'),node('b','p',start=3),
                  node('c','p',start=8),node('d','p',start=2,duration=0))
        out=score.evaluate([t],(None,frozenset(),frozenset()))
        self.assertEqual(out['links'],verify([t]))
        self.assertEqual(out['links']['repeated'],4)
        self.assertEqual(out['links']['overlap'],2)
        self.assertEqual(out['links']['parent_ties'],1)
        t['spans'][-1]['tags'].append(dict(key='crisp.op_kind',value='test'))
        self.assertEqual(score.evaluate([t],(None,set(),set()))['links']['test'],1)

    def test_strict_gate(self):
        g=score.group()
        g['rules']['direct'].update(correct=20,false=2)
        g['rules']['both'].update(correct=19,false=1)
        g['rules']['receiver'].update(correct=20,false=2)
        score.finalize(g)
        self.assertTrue(g['rules']['both']['passes'])
        self.assertFalse(g['rules']['receiver']['passes'])
