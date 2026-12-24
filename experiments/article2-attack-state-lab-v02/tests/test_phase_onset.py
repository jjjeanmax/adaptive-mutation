"""Paired evidence must be causal and scoped, including on loss and recovery."""
from pathlib import Path
import sys
import unittest
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phase_replay.onset_fit import labels, metrics, original, BASE, SOURCES
from phase_gaps import ALL, Routine, NAMES
from phase_onset import evidence, WIDTHS, PairStream, IntervalModel, predict


def event(t, ref=(1, 2)):
    return dict(source='http', method='GET', status=200, bytes=120, occurred_s=t,
                received_s=t+.001, local_ref=ref)


def model(name, best):
    return dict(columns=WIDTHS[name], base=[12.*(i==best) for i in range(7)],
                temperature=1., threshold=.8, trees=[[[-1, 0., 0, 0, 0.]] for _ in range(560)])


class Timing(unittest.TestCase):
    def test_return_and_margin(self):
        self.assertEqual(labels([0., .2, .253], [1, 3, 1], .2, .25), (1, 6, 1))
        self.assertEqual(labels([0., .253], [1, 4], .2, .25), (1, 6, 4))
        self.assertEqual(labels([0., .2530001], [1, 4], .2, .25), (1, 1, 1))

    def test_second_clock_matters(self):
        y = np.arange(6)
        self.assertEqual(metrics(y, y, y, y==0, y), (0., 1., 1.))
        worst, hit, _ = metrics(y, np.full(6,6), y, y==0, np.roll(y,1))
        self.assertEqual((worst, hit), (1., 0.))

    def test_late_word(self):
        j = next(iter(NAMES))
        h = [(.15+i*.001,j,.22) for i in range(4)]
        x = evidence(h,.25,Routine([[j]*4]))
        self.assertEqual(x[:2], [4,4])
        self.assertEqual(x[6:12], [0]*6)
        offset = 6+6+2*(6+len(NAMES))
        self.assertEqual(x[offset:offset+6], [1,1,4,0,4,0])
        self.assertEqual(x[offset+6+6+len(NAMES)], 0)

    def test_return_set_on_change_and_no_data(self):
        heads = {k: IntervalModel(model(k,v),k) for k,v in zip(WIDTHS,[2,6])}
        row = [0]*WIDTHS['onset']
        both = predict(row,heads)
        self.assertEqual(both['joint50'][0], (2,))
        self.assertEqual(both['onset'][0], ALL)
        for value in predict(None,heads).values():
            self.assertEqual(value, (ALL, ()))
        with self.assertRaises(ValueError):
            predict(row[:-1],heads)
        with self.assertRaises(ValueError):
            IntervalModel(model('joint50',2),'onset')


class Scopes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.params = original(BASE)[:3]

    def setUp(self):
        self.stream = PairStream(*self.params)
        self.a = ('s','a')
        self.b = ('s','b')

    def test_no_names_no_references(self):
        values = []
        for key,ref in [(self.a,(1,2)), (self.b,None)]:
            x = self.stream.cut(key,.2,[event(.18,ref)],SOURCES)
            self.assertIsNone(x[-1])
            values.append(self.stream.cut(key,.25,[event(.219,ref)],SOURCES)[-1])
        self.assertEqual(values[0],values[1])
        self.assertEqual(len(values[0]),WIDTHS['onset'])
        self.stream.close(self.a)
        self.assertNotIn(self.a,self.stream.past)
        self.assertIn(self.b,self.stream.past)

    def test_empty_is_not_outage(self):
        self.stream.cut(self.a,.2,[],SOURCES)
        x = self.stream.cut(self.a,.25,[event(.21)],SOURCES)[-1]
        self.assertEqual(x[17:35],[0]+[-1]*17)
        self.stream.cut(self.b,.2,[],dict(SOURCES,http=False))
        self.assertIsNone(self.stream.cut(self.b,.25,[event(.21)],SOURCES)[-1])
        self.assertNotIn(self.b,self.stream.past)

    def test_receipt_must_be_strictly_earlier(self):
        with self.assertRaises(ValueError):
            self.stream.cut(self.a,.2,[dict(event(.18),received_s=.2)],SOURCES)

    def test_late_receipt_only_updates_next_pair(self):
        self.stream.cut(self.a,.2,[event(.18)],SOURCES)
        late = dict(event(.17), received_s=.2)
        x = self.stream.cut(self.a,.25,[late],SOURCES)[-1]
        self.assertEqual(x[35:37],[1,1])


if __name__ == '__main__':
    unittest.main()
