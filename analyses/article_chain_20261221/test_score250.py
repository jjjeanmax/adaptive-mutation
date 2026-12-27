"""250. Срок получения, сверка и применение на условных и обезличенных записях."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from statistics import median
import unittest

import position250 as pos
import score250 as score


ARMS = ('previous', 'whole', 'group')
SEAL = '4211ee4025f29d3d5c6b264e424f9a6c5649535c4f535a1a87f468dd70158232'


def event(sent=10, checked=30, use=40, done=50, mask=1, hold=True):
    return sent, [0,mask,63,0,500,sent,sent+1,checked,use,done,hold,
                  mask if hold else 63,63,19]


def prepare(events):
    plain = [event(use=60,done=61) for _ in events]
    split = [event(use=55,done=56) for _ in events]
    return dict(plain=plain, split=split, **{a:events[:] for a in ARMS})


def evaluate(events, limits, labels=None, **kw):
    pooled = defaultdict(lambda:defaultdict(Counter))
    clocks = defaultdict(lambda:defaultdict(list))
    labels = labels if labels is not None else [0]*len(events)
    refs = [(0,0,0,q) for q in labels]
    out = score.grade('test', prepare(events), limits, refs,
                      kw.get('pairs',()), kw.get('first',()), kw.get('heads',()),
                      pooled, clocks)
    return out['group'], clocks['test/group']


class Timing(unittest.TestCase):
    def test_strict_windows(self):
        for limit in (9,10,11,30,31,40,50,51,60):
            with self.subTest(limit=limit):
                result, times = evaluate([event()], [limit])
                x = result['all']
                self.assertEqual((x['local'],x['strict'],x['confirmed'],x['completed']),
                                 (1, int(limit>10), int(limit>30), int(limit>50)))
                self.assertEqual(times['limit'],[min(55,limit)])
                self.assertEqual(times['local_limit'],[55])
                self.assertEqual(times['extra'],[-20])
                self.assertEqual(times['work'],[1])
                self.assertEqual('late_receipt' in result, limit<=10)

    def test_tied_clocks(self):
        for read in (event(checked=20,use=20),event(done=40)):
            x = evaluate([read],[60])[0]['all']
            self.assertEqual(x['strict'],1)
            self.assertFalse(x['local_check'] or x['completed'] or x['confirmed'])

    def test_expiry_tie_and_loss_are_not_usable(self):
        items = [event(hold=False),event(done=250_000_000),event(mask=63),
                 event(mask=3),event(mask=2)]
        x = evaluate(items,[60]*5)[0]['all']
        self.assertEqual((x['issued'],x['expired'],x['ambiguous'],x['excluded'],
                          x['used_excluded'],x['own']), (2,1,3,1,1,0))

    def test_pair_and_change_need_every_member(self):
        events = [event(),event(mask=8),event(mask=8),event(mask=63)]
        answers,_ = evaluate(events,[55,55,10,55],[0,3,3,3],first={0,1},
                             pairs=[(3,0,1,None),(3,0,2,None),(3,0,3,None)],
                             heads=[(3,[1]),(3,[1,2]),(3,[3]),(3,[])])
        self.assertEqual(answers['pairs'],answers['pair_03'])
        self.assertEqual(answers['first']['n'],2)
        self.assertEqual(answers['first_q3']['strict'],1)
        self.assertEqual(answers['changes']['observed'],3)
        for tag,n in [('pairs',3),('changes',4)]:
            row = answers[tag]
            self.assertEqual((row['n'],row['issued'],row['strict'],row['local']), (n,2,1,2))

    def test_thresholds_per_phase_inclusive(self):
        labels = [i//20 for i in range(120)]
        rows = [event(mask=(1<<q) if i%20<16 else 63) for i,q in enumerate(labels)]
        rows[-1] = event(mask=1)
        score1,_ = evaluate(rows,[55]*120,labels)
        self.assertEqual(score1['full']['confirmed'],1)
        score2,_ = evaluate(rows,[10]+[55]*119,labels)
        self.assertEqual(score2['full']['issued'],1)
        self.assertEqual(score2['full']['strict'],0)
        rows[-2] = event(mask=2)
        score3,_ = evaluate(rows,[55]*120,labels)
        self.assertEqual(score3['full']['issued'],0)
        short,_ = evaluate(rows[:100],[55]*100,labels[:100])
        self.assertNotIn('full',short)


class Compare(unittest.TestCase):
    def test_gain_loss_and_ties(self):
        late = event(55,57,58,59)
        samples = prepare([event(),late,event(),late,event()])
        samples['group'] = [late,event(),event(),late,event(checked=40)]
        table = score.contrasts(samples,[50]*5,[(0,0,0,0)]*5)
        self.assertEqual(table['whole_group_strict'],dict(n=5,both=2,gain=1,loss=1))
        self.assertEqual(table['whole_group_local_check'],dict(n=5,both=1,gain=1,loss=2))
        self.assertEqual(table['previous_whole_confirmed'],dict(n=5,both=3,gain=0,loss=0))

    def test_unequal_predictions_are_rejected(self):
        for field in range(5):
            samples = prepare([event()])
            samples['group'] = [event()]
            samples['group'][0][1][field] += 1
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                score.contrasts(samples,[50],[(0,0,0,0)])

    def test_execution_rank(self):
        for n in (1,2,3):
            forward = [f'{n}/{j+1}' for j in range(n)]
            for rev in (0,1):
                self.assertEqual([pos.identify(n,j,rev) for j in range(n)],
                                 forward[::-1] if rev else forward)
        for args in ((0,0,0),(4,1,0),(2,-1,0),(2,2,0),(1,0,2)):
            with self.assertRaises((ValueError, AssertionError, RuntimeError)):
                pos.identify(*args)


class PublicNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tab = json.loads(score.OUT.read_bytes())
        cls.ranks = json.loads(pos.OUT.read_bytes())

    def test_recombine_run_counts_and_thresholds(self):
        self.assertEqual(len(self.tab['runs']),96)
        self.assertEqual(len(self.tab['timing']),24)
        for name,stats in self.tab['timing'].items():
            tag,arm = name.rsplit('/',1)
            combined = defaultdict(Counter)
            for i in range(12):
                cells = self.tab['runs'][f'{i}/{tag}'][arm]
                for field,c in cells.items():
                    combined[field].update(c)
                per_phase = [cells.get(f'q{j}',{}) for j in range(6)]
                if not all(per_phase):
                    self.assertNotIn('full',cells)
                    continue
                for field in ('issued','local','strict','confirmed','local_check','completed'):
                    passed = all(c[field]*5>=4*c['n'] and c['excluded']*20<=c['n'] and
                                 c['used_excluded']*20<=c['n'] for c in per_phase)
                    self.assertEqual(cells['full'][field],int(passed))
            self.assertEqual({k:dict(v) for k,v in combined.items()},stats)
            self.assertEqual([stats[k]['n'] for k in ('all','pairs','first','changes','full')],
                             [6088,524,93,108,4])
            self.assertEqual(stats['pair_03']['issued'],0)

    def test_cross_counts(self):
        for key,pairs in self.tab['paired'].items():
            self.assertEqual(len(pairs),12)
            for label,c in pairs.items():
                a,b,field = label.split('_',2)
                left = self.tab['timing'][key+'/'+a]['all'][field]
                right = self.tab['timing'][key+'/'+b]['all'][field]
                self.assertEqual((c['loss']+c['both'],c['gain']+c['both']), (left,right))
                self.assertLessEqual(c['both']+c['gain']+c['loss'],c['n'])

    def test_positions_and_medians_from_recorded_clocks(self):
        self.assertEqual(sha256(score.x.OUT.read_bytes()).hexdigest(),SEAL)
        self.assertEqual(self.ranks['records'],SEAL)
        self.assertEqual(self.tab['records'],SEAL)
        self.assertTrue(self.ranks['retrospective'])
        self.assertEqual(len(self.ranks['timing']),8)
        saved = score.sealed()
        for tag,bins in self.ranks['timing'].items():
            rank_times = defaultdict(list)
            limits,works = [],defaultdict(list)
            groups = fast = 0
            for i in range(12):
                name = f'{i}/{tag}/'
                traces = {arm:saved['records'][name+arm][0]
                          for arm in ('plain','split',*ARMS)}
                groups += len(traces['group'])
                fast += saved['optimized'][name+'group']
                for batch in zip(*traces.values(),strict=True):
                    _,_,plain = batch[0]
                    _,_,split = batch[1]
                    sent,_,rows = batch[-1]
                    # Фактический порядок по началу работы, без применения identify.
                    order = sorted(range(len(rows)), key=lambda j:rows[j][5])
                    for rank,j in enumerate(order,1):
                        rank_times['all'].append(sent)
                        rank_times[f'{len(rows)}/{rank}'].append(sent)
                        limits.append(min(plain[j][8], split[j][8]))
                        for arm,(_,_,entries) in zip(ARMS,batch[2:],strict=True):
                            row = entries[j]
                            if row[:5]!=rows[j][:5]:
                                self.fail('разные ответы перед измерением времени')
                            works[arm].append(row[6]-row[5])
            self.assertEqual(self.tab['fast'][tag],dict(n=groups,optimized=fast))
            self.assertEqual((groups,fast),(5120,5114))
            self.assertEqual(set(rank_times),set(bins))
            for key,values in rank_times.items():
                row = bins[key]
                self.assertEqual((len(values),2*median(values)),(row['n'],row['median2_ns']))
                self.assertEqual(row['miss'],row['own']-row['local'])
                self.assertEqual(row['miss_strict'],row['own']-row['strict'])
            for field in ('n','local','strict','own','miss','miss_strict'):
                self.assertEqual(sum(v[field] for k,v in bins.items() if k!='all'),
                                 bins['all'][field])
            for arm in ARMS:
                clock = self.tab['median2_ns'][tag+'/'+arm]
                self.assertEqual(clock['work'],2*median(works[arm]))
                self.assertEqual(clock['local_limit'],2*median(limits))
            for field in ('n','local','strict','own'):
                self.assertEqual(self.tab['timing'][tag+'/group']['all'][field],
                                 bins['all'][field])


if __name__ == '__main__':
    unittest.main()
