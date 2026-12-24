from unittest import TestCase
import score122 as q
import family122 as f


class Test122(TestCase):
    def test_exact_changes(self):
        self.assertEqual(q.comparison(['correct','wrong','absent'],['correct','uncertain','absent']),
                         {'wrong_uncertain':1})

    def test_missing_point(self):
        with self.assertRaises(ValueError):
            q.comparison(['correct'],[])

    def test_family_counts_are_paired(self):
        d=f.differences([(1,-1),(0,0),(-1,1),(4,2)])
        self.assertEqual([d[k] for k in ('n','both_tied','both_better','both_worse','neither_worse')],
                         [4,1,1,1,2])
        self.assertEqual((d['correct'],d['wrong']),(4,2))

    def test_two_schedules_same_identity(self):
        rows=[{k:{j:{'yes':int(i==j)} for j in (0,1)} for k in q.ALL} for i in (0,1)]
        self.assertEqual(q.tally(rows,'yes')['fresh'],dict(single=1,bursts=1,joint=0))
        rows[0]['fresh'][3]=rows[0]['fresh'].pop(1)
        with self.assertRaisesRegex(ValueError,'coverage'):
            q.tally(rows,'yes')

    def test_archive_joins(self):
        self.assertEqual(q.joint(),q.z.read('joint122_result'))

    def test_coverage_and_no_singleton_overwrites(self):
        for mode in ('single','bursts'):
            v=q.z.read(mode+'122_result')
            self.assertEqual(v['trace'],q.PINS[mode])
            for schedule in (v,v['delay5']):
                self.assertFalse(schedule['gate']['passed'])
                for k,r in schedule['results'].items():
                    self.assertEqual(r['totals']['n'],103032)
                    self.assertEqual(sum(r['grid']['total'].values()),102816)
                    self.assertEqual(len(r['grid']['cells']),72)
                    if k in q.NAMES:
                        self.assertTrue(set(schedule['diagnostics'][k]['changes_vs_veto'])
                                        <={'uncertain_correct','uncertain_wrong'})

    def test_paired_margins_and_phase_boundaries(self):
        v=q.z.read('family122_result')
        for k,r in v['transitions'].items():
            for tag,item in r.items():
                ref=v['transitions']['ten'][tag]
                self.assertLessEqual(item['both'],min(item['single'],item['bursts']))
                self.assertEqual(item['both'],ref['both']+item['gained']-item['lost'])
                self.assertLessEqual(item['single']+item['bursts']-item['both'],item['n'])
        for mode in q.m.MODES:
            result=q.z.read(mode+'122_result')
            for k,methods in v['families'].items():
                row=methods['all'][mode]
                self.assertEqual(row['n'],108)
                base=result['results']['ten']['grid']['total']
                current=result['results'][k]['grid']['total']
                for field in ('correct','wrong'):
                    self.assertEqual(row.get(field,0),current[field]-base[field])
                self.assertEqual(result['results'][k]['from_three'][0]['hit'],
                                 v['transitions'][k]['q3_q0'][mode])
