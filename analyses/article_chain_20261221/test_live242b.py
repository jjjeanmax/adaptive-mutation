import json
import unittest

import score242b as s
from live242b import MODES, observe239


class ReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = s.load()
        cls.results = s.score(cls.data)
        cls.counts = cls.results['counts']

    def test_summary(self):
        saved = json.loads(s.OUT.read_bytes())
        self.assertEqual(saved.pop('archive'),s.digest(s.DEST))
        self.assertEqual(saved.pop('program'),s.digest(s.x.Path(s.__file__)))
        self.assertEqual(self.results,saved)

    def test_old_profile(self):
        c = self.counts['original']
        self.assertEqual([c[k]['correct'] for k in MODES],[96,96,96])
        self.assertEqual([c[k]['wrong'] for k in MODES],[24,24,0])
        self.assertEqual([c[k]['right'] for k in MODES],[48,30,48])
        self.assertEqual([c[k]['foreign'] for k in MODES],[12,0,0])

    def test_common_fault(self):
        c = self.counts
        self.assertEqual(c['common_fault']['early']['wrong'],12)
        self.assertEqual(c['common_fault']['early']['foreign'],6)
        for key in ('wrong','foreign'):
            self.assertEqual(c['targets']['early'][key],c['common_fault']['early'][key])
        self.assertEqual(c['swap']['early']['wrong'],0)
        self.assertEqual(c['swap']['checked']['foreign'],6)

    def test_shared_and_retirement(self):
        c = self.counts
        self.assertEqual(c['joint']['early']['right'],6)
        self.assertEqual(c['joint']['early']['unique_right'],0)
        self.assertEqual(c['joint']['early']['foreign'],0)
        for k in MODES:
            self.assertEqual(c['reopen'][k]['foreign'],0)
            self.assertEqual(c['hidden'][k]['correct'],12)
        self.assertEqual([c['hidden'][k]['foreign'] for k in MODES],[6,6,0])

    def test_losses(self):
        c = self.counts
        changes = self.results['changes']['targets']
        for key in ('missing_frame','old_frame'):
            self.assertEqual(c[key]['early']['unknown'],12)
            self.assertEqual(c[key]['early']['right'],0)
        self.assertEqual(changes['checked_correct_lost'],24)
        self.assertEqual(changes['checked_right_lost'],12)
        self.assertEqual(changes['checked_right_gained'],18)
        for k in MODES:
            self.assertEqual(c['actual_first'][k]['full'],72)
            self.assertEqual(c['sender_0'][k]['full'],120)
            self.assertEqual(c['targets'][k]['timely'],240)

    def test_blind_without_output_fields(self):
        # Neither the output nor any post-issue bytes are present in
        # the input to blind(). Reveal each result only after comparison.
        model = observe239.model()
        n = 0
        for run in self.data['runs']:
            replay = s.Replay(model)
            for entry in run['seats'][:2]:
                replay.open(entry)
            for j,row in enumerate(run['rows']):
                if j==4:
                    replay.open(run['seats'][2])
                p = {k:{name:v for name,v in record.items() if name!='seal'}
                     for k,record in row['predictions'].items()}
                answers = replay.blind(j,row['inputs'],p,run['priority'])
                self.assertEqual(s.d.summary(answers),row['masks'])
                n += 1
                if row['retired'] is not None:
                    replay.early.retire(replay.frames[2],at=row['retired'])
                    if len(run['seats'])==4:
                        replay.open(run['seats'][3])
                replay.verify(j,row,run['order'])
                at_close = dict(before=row['inputs']['before'],closed=row['closed'])
                s.d.prev.close(replay.obs,j,at_close,row['at_issue'])
        self.assertEqual(n,1320)

    def test_changed_observation_or_result(self):
        for mode in MODES:
            data = s.load()
            row = data['runs'][0]['rows'][-1]
            row['actions'][mode][-1] += 1
            with self.assertRaises(ValueError):
                s.score(data)
        for name in ('at_issue','at_use'):
            data = s.load()
            data['runs'][0]['rows'][0][name]['who'] += 1
            with self.assertRaises(ValueError):
                s.score(data)
        data = s.load()
        data['runs'][0]['rows'][0]['predictions']['early']['frame'] = 1
        with self.assertRaises(ValueError):
            s.score(data)
