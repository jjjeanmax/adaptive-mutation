"""Regression checks that need no private or external data."""
from pathlib import Path
import json
import unittest

import predict260 as pred
import score260c as scoring
import audit260d


class TestArchive(unittest.TestCase):
    def test_pins_and_counts(self):
        saved = json.loads(scoring.live.DEST.read_bytes())
        self.assertEqual(scoring.a.c.digest(scoring.live.DEST),scoring.LOCK)
        self.assertEqual(saved['pins'],scoring.live.pins())
        self.assertEqual(saved['arms'],list(scoring.live.ARMS))
        for mode in scoring.live.MODES:
            rows = [r for i in range(12)
                    for r in scoring.live.unpack(saved['records'][f'{i}/{mode}'])]
            self.assertEqual(len(rows),6088)
            if mode=='clean':
                self.assertTrue(all(len(set(row))==1 for row in rows))

    def test_invalid_width_and_omission(self):
        live = scoring.live
        def encode(data):
            return live.b64encode(live.zlib.compress(data)).decode(),1,live.a.pin(data)
        for mask in (bytes([1,1]),bytes([5,6,1,1]),bytes([1,1,2,4])):
            with self.assertRaises((ValueError,AssertionError,RuntimeError)):
                live.unpack(encode(mask))

    def test_inclusion_is_not_correctness(self):
        refs = [(None,None,None,0)]*4
        totals = scoring.compare(refs,[1,3,2,3],[3,2,3,1])['all']
        self.assertEqual(totals,dict(n=4,omitted=2,new_exclusion=1,rescue=1,
                                     lost_single=1,gained_single=1))

    def test_controls(self):
        s = json.loads(scoring.DEST.read_bytes())
        self.assertEqual(s['seal'],scoring.LOCK)
        self.assertEqual(s['script'],scoring.a.c.digest(Path(scoring.__file__)))
        self.assertIsNone(s['corporate'])
        self.assertIsNone(s['primary_delivery'])
        self.assertFalse(any(s['qualifies_before_time'].values()))
        for arm in scoring.live.ARMS:
            key = 'both_bursts/'+arm
            w = s['calls'][key]
            self.assertEqual(sum(w[f'q{q}']['n'] for q in range(6)),6088)
            for tag in ('all','first','pairs'):
                old = s['calls']['both_bursts/current'][tag]['correct']
                cell = w[tag]
                self.assertEqual(cell['correct'],old+cell['gain']-cell['loss'])
            if 'possible' in arm:
                self.assertEqual(s['compared_to_clean'][key]['all']['omitted'],0)
        data = json.loads(audit260d.DEST.read_bytes())
        self.assertEqual(data['seal'],scoring.LOCK)
        self.assertEqual(data['counts']['both_bursts/possible']['wider'],14)


class TestAuxiliary(unittest.TestCase):
    def test_no_current_reply_or_future(self):
        def read(reply,extra):
            item = dict(task='Read the report',steps=[
                dict(tool='read',args={},obs=reply),*extra])
            return next(pred.stream(item,('read','check')))
        self.assertEqual(read('reply',[]),read('other reply',[
            dict(tool='check',args=dict(value=1),obs='done')]))

    def test_denominators(self):
        data = json.loads((scoring.HERE/'score260.json').read_bytes())
        self.assertIsNone(data['phase_accuracy'])
        self.assertIsNone(data['corporate'])
        self.assertFalse(data['eligible'])
        for part,n,count in [('val',21,9721),('test',29,9796)]:
            group = data['parts'][part]
            self.assertEqual(group['same']['n'],n)
            for name,m in group['methods'].items():
                paired = group['same']['methods'][name]
                total = 0
                for side in ('positive','negative'):
                    fields = ('correct','wrong','uncertain')
                    self.assertEqual(sum(paired[side][f] for f in fields),n)
                    total += sum(m['steps']['selective/all/'+side][f] for f in fields)
                self.assertEqual(total,count)
                self.assertLessEqual(paired['both'],paired['positive']['correct'])
