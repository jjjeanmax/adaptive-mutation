import unittest

from .stream import DecisionStream, PERIOD_NS


class ContinuousLineageTest(unittest.TestCase):
    def test_open_ended_ticks_binding_causality_and_explicit_stop(self):
        rows = []
        service = DecisionStream('test-sid','test-epoch','test-boot',0,rows.append)
        bound = {'binding':list(service.binding),'type':'snapshot','complete':True}
        service.ingest({**bound,'revision':0,'items':[],'source_ns':1}, 2)
        tick = PERIOD_NS
        service.ingest({**bound,'revision':1,'items':[['A','a',3]],'source_ns':tick}, tick)
        # The arrival at the exact grid time cannot affect that decision.
        self.assertEqual(rows[0]['point'],{'A':0,'B':0})
        service.advance(2*tick)
        self.assertEqual(rows[-1]['point'],{'A':1,'B':0})
        foreign = dict(bound,type='stop',binding=['b',*service.binding[1:]])
        self.assertEqual(service.ingest(foreign,2*tick+1),'foreign_binding')
        service.advance(501*tick)
        self.assertEqual([r['tick_ns'] for r in rows], list(range(tick,502*tick,tick)))
        self.assertEqual(rows[-1]['point'],{'A':0,'B':0})
        self.assertEqual(rows[-1]['basis'],dict.fromkeys('AB','stale_snapshot'))
        self.assertEqual(service.ingest({**bound,'type':'stop'},502*tick),'stopped')
        service.advance(510*tick)
        self.assertEqual(len(rows),502)


if __name__ == '__main__':
    unittest.main()
