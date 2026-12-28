"""Checks using the public sealed rows only. No private phase labels needed."""
import json
from pathlib import Path
import unittest

import budget259
import score259 as stream
import score259b as timing


class TestArchivedEpisodes(unittest.TestCase):
    def test_strict_onset_and_deadline(self):
        stop = stream.LIMIT * stream.UNIT
        refs = [(0,2,None,3),(1,1,None,3),(stop,stop+1,None,3)]
        for ties in (True,False):
            cell = stream.opportunities(refs,[8,8,8],[0,1,2],3,0,stop+2,ties)
            self.assertEqual(cell['positive_correct'],int(ties))
            self.assertEqual(cell['some_correct'],1)
        cell = stream.opportunities(refs,[8,63,8],[0,1,2],3,0,stop+2,False)
        self.assertEqual(cell['some_correct'],0)
        self.assertEqual(cell['tied_onset'],1)

    def test_repeated_phase_and_silent_interval(self):
        rec = {'observation_end_s':4,'truth':[{'time_s':i,'state':q}
                                               for i,q in enumerate([0,5,0,3])]}
        refs = [(0,0,'agent',0,None,None,None,0),(0,0,'other',0,None,None,None,0),
                (0,0,'agent',0,None,None,None,2)]
        spans = list(stream.intervals(rec,refs))
        self.assertEqual([x[-1] for x in spans],[[0],[],[2],[],[1]])
        self.assertEqual([x[0] for x in spans],['start','change','change','change','routine'])

    def test_preserved_forecasts(self):
        s = json.loads(stream.DEST.read_bytes())
        self.assertEqual(s['script'],stream.a.c.digest(Path(stream.__file__)))
        self.assertEqual(s['seal'],stream.a.c.digest(stream.live.DEST))
        for mode,correct,excluded in [('clean',5831,29),('both_bursts',5669,30)]:
            k = mode+'/current'
            call = s['calls'][k]
            self.assertEqual([call['all'][f] for f in
                              ('n','correct','excluded','changed','gain','loss')],
                             [6088,correct,excluded,1,0,0])
            self.assertEqual((call['before_last']['changed'],call['last']['changed']),(1,0))
            self.assertEqual(call['pair_q3']['correct'],1)
            for name in ('strict','including_ties'):
                ep = s['episodes'][k+'/'+name]
                self.assertEqual(ep['change']['positive_correct'],13)
                self.assertEqual(ep['change']['n'],108)
                self.assertEqual(ep['start']['n'],12)
                self.assertEqual(ep['routine']['n'],12)
                for field in ep['change']:
                    self.assertEqual(ep['change'][field],
                                     sum(ep['change/q'+str(i)][field] for i in range(6)))
        self.assertIsNone(s['corporate'])
        self.assertIsNone(s['primary_delivery'])


class TestNumericalReceiver(unittest.TestCase):
    def test_strict_precedence(self):
        row = [1,16,17,1,10,5,12,13,14,15,20,1,1,1]
        self.assertEqual(timing.evaluate(row,0)['paired'],1)
        for i,value,local in [(1,13,1),(2,13,1),(7,14,0),(6,5,0),(9,timing.LIMIT,0)]:
            other = row.copy()
            other[i] = value
            x = timing.evaluate(other,0)
            self.assertEqual((x['paired'],x['local']),(0,local))

    def test_late_answer_is_not_used(self):
        row = [1,16,17,1,10,5,16,17,14,15,20,1,63,0]
        cell = timing.evaluate(row,0)
        self.assertEqual((cell['issued'],cell['local'],cell['use_ambiguous']),(1,0,1))
        cell = timing.evaluate(row,4)
        self.assertEqual((cell['excluded'],cell['use_excluded']),(1,0))

    def test_full_runs_do_not_pool(self):
        rows = [[[20,16,1,16,16,1] for _ in range(6)] for i in range(12)]
        for group in rows[4:]:
            group[0] = [0]*6
        self.assertEqual(timing.passed(rows)['paired'],4)
        rows[0][3][4] -= 1
        self.assertEqual(timing.passed(rows)['paired'],3)
        rows[1][1][5] += 1
        self.assertEqual(timing.passed(rows)['paired'],2)

    def test_reported_limits_do_not_depend_on_mask_quality(self):
        data = budget259.audit()
        self.assertEqual(json.loads(budget259.DEST.read_bytes()),data)
        for k,runs in data['full'].items():
            self.assertEqual(sum(r['n'] for r in runs),2311)
            self.assertEqual(sum(r['minimum'] for r in runs),1857)
            for row in runs:
                self.assertLess(row['ready'],row['minimum'])
                self.assertLessEqual(row['strict'],row['jointly'])
                self.assertLessEqual(row['jointly'],row['issued'])
                if k.endswith('/65536'):
                    self.assertEqual(row['n'],row['issued'])

    def test_pinned_local_records(self):
        t = json.loads(timing.DEST.read_bytes())
        s = json.loads(stream.DEST.read_bytes())
        self.assertEqual(t['script'],timing.a.c.digest(Path(timing.__file__)))
        self.assertEqual(t['seal'],timing.LOCK)
        self.assertIsNone(t['corporate'])
        self.assertIsNone(t['primary_delivery'])
        count = 0
        for i,mode,size,rows in timing.evidence():
            k = f'{mode}/{size}'
            self.assertEqual(len(rows),sum(x[0] for x in t['per_run'][k][i]))
            count += len(rows)
        self.assertEqual(count,24352)
        for k,runs in t['per_run'].items():
            self.assertEqual(timing.passed(runs),t['full_pass'][k])
            self.assertEqual(t['full_pass'][k]['paired'],0)
            for q in range(6):
                cell = t['calls'][k][f'q{q}']
                previous = s['calls'][k.split('/')[0]+'/current'][f'q{q}']
                for j,field in enumerate(t['fields']):
                    self.assertEqual(cell[field],sum(row[q][j] for row in runs))
                self.assertEqual((cell['issued'],cell['excluded']),
                                 (previous['correct'],previous['excluded']))
                self.assertLessEqual(cell['paired'],cell['local'])
                self.assertLessEqual(cell['local'],cell['used'])
                self.assertLessEqual(cell['used'],cell['issued'])
                self.assertLessEqual(cell['paired'],cell['correct_valid_early'])
                self.assertLessEqual(cell['correct_valid_early'],cell['correct_received_early'])
                self.assertLessEqual(cell['correct_received_early'],cell['correct_ready_early'])
                self.assertLessEqual(cell['correct_received_early'],cell['correct_issued_early'])


if __name__ == '__main__':
    unittest.main()
