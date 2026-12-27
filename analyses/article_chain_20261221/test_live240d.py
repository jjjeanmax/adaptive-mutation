"""Numeric controls only. Never starts another timed run."""
import json
import unittest

import score240d as s
from score240d import live, trial, guard240, DUE


class LocalChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.read()
        cls.saved = json.loads(s.OUT.read_bytes())

    def test_exact_record_replay(self):
        self.assertEqual(s.pack(s.audit(self.data)),s.OUT.read_bytes().replace(b'\r\n',b'\n'))
        self.assertIsNone(self.saved['phase_accuracy'])
        for row in self.saved['by_size'].values():
            for field in ('main','fixed','state','bound'):
                self.assertEqual(row[field+'_changed'],0)

    def test_new_attempt_no_inheritance(self):
        for triple in self.data['triples']:
            rows = triple['arms']['local']
            self.assertEqual(rows[1]['main'].bit_count(),1)
            self.assertEqual((rows[3]['main'],rows[3]['fixed']),(63,63))
            self.assertFalse(rows[3]['applied'])
            self.assertFalse(rows[2]['after_end'])
            self.assertFalse(rows[5]['after_end'])

    def test_same_preparation_for_different_future_events(self):
        # One closed prefix. No intake, third result or purpose passed to prepare.
        for marker,expiry,gap in [(0,DUE,1),(None,DUE,1),(1,DUE,1),(0,1,1),
                                  (0,DUE,DUE),(0,DUE,DUE+1)]:
            obs = guard240.Session('s',0,live.observe239.model(),original=True)
            record = live.assign(0,dict(issued=1,bind=2,until=DUE))
            obs.feed(record)
            head = dict(seen=5,accepted=3,marker=0,fields=4,issue=6)
            trial.predict(obs.feed,0,head)
            trial.finish(obs,0,dict(ended=None,close=7,attempt=0))
            record = live.assign(1,dict(issued=8,bind=9,until=8+expiry))
            obs.feed(record)
            prepared = live.prepare(obs,record)
            self.assertEqual(prepared[0],6)
            self.assertEqual(prepared[1][0].bit_count(),1)
            stamp = 6+gap if gap>=DUE else 14
            head = dict(seen=12,accepted=10,marker=marker,fields=11,issue=stamp)
            expected = trial.predict(obs.feed,1,head)
            key = trial.owner(marker) if marker is not None else None
            self.assertEqual(live.resolve(record,prepared,key,10,12,11,stamp,live.SIG),expected)
            if marker!=0 or expiry==1 or gap>DUE:
                self.assertEqual((expected['main'],expected['fixed']),(63,63))

    def test_unsupported_signature(self):
        record = live.assign(0,dict(issued=1,bind=2,until=DUE))
        with self.assertRaises(ValueError):
            live.resolve(record,(None,(63,63)),None,3,4,5,6,('other','GET',0,6))

    def test_timings_and_instant_bound_are_distinct(self):
        t = dict(issued=1,until=DUE,accepted=2,fields=3,emitted=5,received=6,used=8,
                 finish=9,ended=10,main=1,state='source',bound=True,claimed=True,
                 applied=True,after_end=False)
        c = dict(issued=1,fields=3,step=7,used=8)
        row = s.metrics(t,c,10)
        self.assertEqual(row['timely'],1)
        self.assertEqual(row['issued_paired'],0)
        self.assertEqual(row['issued_instant_step'],1)
        self.assertEqual(s.metrics(t,dict(c,step=6),10)['issued_instant_step'],0)
        with self.assertRaises(ValueError):
            s.metrics(dict(t,received=8),c,10)

    def test_design_not_reordered(self):
        broken = dict(self.data,triples=list(reversed(self.data['triples'])))
        with self.assertRaises(ValueError):
            s.audit(broken)


if __name__ == '__main__':
    unittest.main()
