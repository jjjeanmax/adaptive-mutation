"""Fitted passive models and counters, no raw records needed."""
import unittest
from score93 import extensions,load,PIN,DensityStream,predict,SOURCES


class FitTests(unittest.TestCase):
    def test_worker_predictions(self):
        words,base,vocabulary,heads = load(PIN)
        state = DensityStream(words,base,vocabulary)
        for i in range(4,17):
            t=i*.05
            evt=dict(occurred_s=t-.02,received_s=t-.01,source='http',status=200,
                     method='GET',bytes=20)
            def run(scope,extras):
                return predict(state,heads,('s',scope),t,[dict(evt,**extras)],SOURCES)
            a=run('x',dict(local_ref=[1,4+i%3]))
            self.assertEqual(a,run('y',dict(local_ref=[50,34+i%3])))
            self.assertTrue(all(len(item.probabilities)==6 for item in a))
            b=run('z',{})
            self.assertEqual(a[:2],b[:2])
            self.assertEqual(b[1],b[2])

    def test_extended_answer_count(self):
        rows=[dict(calls=[v],labels=[q],extended=[True],original=[6],cuts=[0],
                   arrivals=[1],stops=[limit]) for q,v,limit in
              [(0,2,20),(1,0,20),(3,3,20),(3,3,1),(3,6,20)]]
        self.assertEqual(extensions(rows),dict(n=5,timely=1,late=1,other_wrong=1,
                                                false_active=1,false_routine=1,unknown=1))
