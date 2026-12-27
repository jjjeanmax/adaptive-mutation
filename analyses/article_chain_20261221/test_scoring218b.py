"""Check alternative-history scoring without opening the private data."""
from collections import Counter, defaultdict
import unittest

import score218b as s


class AuditTests(unittest.TestCase):
    def test_denominators_and_early_slice(self):
        target = defaultdict(Counter)
        inputs = [(0,0,'regular',0), (0,0,'other',1), (0,0,'other',1), (0,0,'other',1)]
        got = s.collect(target, [1,3,2,12], [1,2,3,1], [1,2,3,12],
                        inputs, {1}, [(1,0,1,None),(1,0,2,None)])
        self.assertEqual(got['q1'], [3,1,1])
        self.assertEqual(target['q1']['ambiguous'], 2)
        self.assertEqual(target['q1']['new_error'], 0)
        self.assertEqual(target['first_q1']['lost'], 1)
        self.assertEqual(target['all']['misses_clean'], 1)
        self.assertEqual(target['pair_q1'], Counter(n=2,correct=1,gained=1,lost=1))

    def test_no_rounding_and_per_phase_limits(self):
        t = {f'q{i}':dict(n=20,correct=16,excluded=1) for i in range(6)}
        self.assertTrue(s.gate(t))
        t['q4'].update(n=21)
        self.assertFalse(s.gate(t))
        t['q4'].update(n=19)
        self.assertFalse(s.gate(t))

    def test_substitute_and_lose_signals_separately(self):
        c = s.trial.change
        rec = s.p.Completed(('s','t',1),'r','a','a',409,11)
        self.assertEqual(c(409,rec,'alternate',0),(200,rec))
        self.assertEqual(c(409,rec,'alternate',1),(409,rec._replace(code=200)))
        self.assertEqual(c(409,rec,'drop_service',0),(None,rec))
        self.assertEqual(c(409,rec,'wrong_alone',0),(200,None))
        self.assertEqual(c(409,rec,'drop_both',0),(None,None))

    def test_outputs_are_fixed(self):
        data = s.p.c.read('score218b')
        self.assertEqual(s.digest(s.HERE/'sealed218b.json'), s.PIN)
        self.assertEqual(data['sealed'],s.PIN)
        self.assertEqual(len(data['by_run']),1296)
        for k in ('actual_use','corporate_incidents','delivery'):
            self.assertIsNone(data[k])
        for tag,item in data['counts'].items():
            mode,channel,fault,method = tag.split('/')
            base = data['counts'][f'{mode}/{channel}/{fault}/reset']
            for q in range(6):
                label = f'q{q}'
                recorded = [row[label] for name,row in data['by_run'].items()
                            if '/'.join(name.split('/')[:1]+name.split('/')[2:])==tag
                            and label in row]
                totals = [sum(col) for col in zip(*recorded,strict=True)]
                x, y = item[label], base[label]
                self.assertEqual(totals,[x['n'],x['correct'],x['excluded']])
                self.assertEqual(x['correct']-y['correct'],x['gained']-x['lost'])
                self.assertEqual(x['excluded']-y['excluded'],x['new_error']-x['removed_error'])
            self.assertEqual(item['all']['n'],6088)
            self.assertEqual(item['pairs']['n'],524)
            if method=='union' and fault in s.CONFLICT:
                self.assertEqual(item['all']['misses_clean'],0)
                self.assertEqual(item['all']['correct'],data['counts'][
                    f'{mode}/{channel}/service/union']['all']['correct'])
            if method=='union' and fault=='clean':
                self.assertEqual(item['all']['changed'],0)

    def test_registration_is_not_delivery(self):
        import onset218b as onset
        for stop in (5,6):
            row = onset.measure(2,3,(5,stop,'agent',1,stop))
            self.assertEqual(row['gained'],1)
            self.assertEqual(row['gained_with_window'],int(stop>5))
            self.assertEqual(row['gained_at_return'],int(stop==5))
        self.assertEqual(onset.measure(3,3,(4,9,'agent',1,9))['correct_with_window'],0)
        self.assertEqual(onset.measure(1,3,(4,9,'agent',1,9))['excluded'],1)

    def test_onset_matches_original_scoring(self):
        data = s.p.c.read('onset218b')
        self.assertEqual(data['sealed'],s.PIN)
        source = s.p.c.read('score218b')['counts']
        for name,row in data['counts'].items():
            mode,case,method,group = name.split('/')
            self.assertLessEqual(row['gained_with_window'],row['correct_with_window'])
            self.assertLessEqual(row['correct_with_window'],row['positive_window'])
            self.assertLessEqual(row['positive_window'],row['n'])
            if group in ('common','ordered'):
                continue
            stat = source[f'{mode}/early/{case}/{method}'][
                'first_q1' if group=='strict' else group]
            for field in ('n','correct','excluded'):
                self.assertEqual(row[field],stat[field])
            if method!='solo':
                self.assertEqual(row['gained'],stat['gained'])
