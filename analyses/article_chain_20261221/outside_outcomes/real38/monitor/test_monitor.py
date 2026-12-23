from dataclasses import fields
from itertools import permutations
from unittest import TestCase

import audit as a
from observer import Review, predict, visible


def estimate(stream, cut=10, delay=0, drop=None, strict=True):
    return predict(visible(stream,cut,delay,drop),cut,check_conflicts=strict)


class TestMonitor(TestCase):
    def test_only_earlier_observations(self):
        r = Review(9,'approval','A','User',False)
        self.assertEqual(estimate([r]).age,1)
        self.assertEqual(estimate([r],delay=1).reason,'no_approval')
        self.assertEqual(estimate([r,Review(10,'withdrawal','A')]),estimate([r]))
        with self.assertRaises(ValueError):
            predict([r],9,check_conflicts=True)
        with self.assertRaises(ValueError):
            estimate([r],delay=-1)
        self.assertEqual([x.name for x in fields(Review)],
                         ['time','state','revision','kind','own','target_time'])

    def test_withdrawal_of_earlier_approval_on_same_revision(self):
        stream = [Review(1,'approval','A'),Review(5,'approval','A')]
        self.assertEqual(estimate(stream+[Review(7,'withdrawal','A',target_time=1)]).revision,'A')
        self.assertEqual(estimate(stream+[Review(7,'withdrawal','A',target_time=5)]).reason,'withdrawn')
        t = '2026-01-01T00:00:00Z'
        u = '2026-01-01T00:00:30Z'
        with self.assertRaises(ValueError):
            a.restore([['DISMISSED',t,'A','Bot',False],['APPROVED',t,'A','User',False]],
                      [[u,'approved',t,'A','B']])

    def test_no_dismissal_leakage(self):
        t = '2026-01-01T00:00:00Z'
        u = '2026-01-01T00:00:30Z'
        first = a.restore([['APPROVED',t,'A','Bot',False]],[])
        second = a.restore([['DISMISSED',t,'A','Bot',False]],[[u,'approved',t,'A','B']])
        self.assertEqual(visible(first,a.epoch(u)),visible(second,a.epoch(u)))
        self.assertEqual(estimate(second,a.epoch(u)+1).reason,'withdrawn')
        self.assertEqual(estimate(second,a.epoch(u)+1,drop='withdrawal').revision,'A')
        with self.assertRaises(ValueError):
            a.restore([['DISMISSED',t,'A','Bot',False]],[])

    def test_equal_time_has_no_order(self):
        for state in ('change','comment','approval','withdrawal'):
            logs = [Review(1,'approval','Z'),Review(5,'approval','A'),
                    Review(5,state,'A' if state=='withdrawal' else 'B')]
            estimates = {estimate(order) for order in permutations(logs)}
            self.assertEqual(len(estimates),1)
            self.assertIsNone(estimates.pop().revision)
            self.assertEqual(estimate(logs+[Review(9,'approval','B')]).revision,'B')
        self.assertEqual(estimate([Review(3,'approval','A'),Review(4,'withdrawal','B')]).revision,'A')

    def test_no_fallback_to_withdrawn_revision_under_drop(self):
        stream = [Review(2,'approval','A'),Review(4,'withdrawal','A'),
                  Review(5,'approval','B'),Review(5,'approval','C')]
        self.assertEqual(estimate(stream,drop='latest',strict=False).revision,'A')
        self.assertEqual(estimate(stream,drop='latest').reason,'withdrawn')

    def test_time_boundaries(self):
        t = '2026-01-01T00:00:00Z'
        u = '2026-01-01T00:00:30Z'
        v = '2026-01-01T00:00:31Z'
        w = '2026-01-01T00:00:32Z'
        enqueue = ['added_to_merge_queue',t]
        leave = ['removed_from_merge_queue',u]
        for end,status in [(u,'within'),(v,'one_second_later'),(w,'outside')]:
            rows,dup = a.entries([leave,enqueue,['merged',end]],end)
            self.assertEqual((rows,dup),([(a.epoch(t),status)],0))
        rows,dup = a.entries([enqueue,enqueue,leave,['merged',u]],u)
        self.assertEqual(dup,1)
        self.assertEqual([y[1] for y in rows],['unknown','unknown'])
        self.assertEqual(a.entries([enqueue,['merged',u]],u)[0][0][1],'unknown')

    def test_future_labels_cannot_select_an_approval(self):
        stream = [Review(2,'approval','A','Bot',False)]
        result = estimate(stream)
        self.assertEqual(a.score(result,'A','within'),'right_within')
        self.assertEqual(a.score(result,'B','within'),'wrong')
        self.assertEqual(estimate([]).reason,'no_approval')
        self.assertEqual(a.score(estimate([]),'A','within'),'hold')

    def test_per_request_then_repeated(self):
        data = a.report()
        for g,n,again,miss,late,within,adj in [('first',29,39,6,6,11,10),('second',24,34,6,10,10,8)]:
            group = data[g]
            self.assertEqual((group['missing'],group['ties']), (0,0))
            for part,count,errors in [('initial',n,miss),('all',again,late)]:
                series = group[part]
                self.assertEqual(series['intact'],series['lost_withdrawal'])
                self.assertEqual(series['60s'],series['300s'])
                self.assertEqual(series['intact']['checked'],series['intact']['latest'])
                s = series['intact']['checked']
                self.assertEqual((s['n'],s['right'],s['wrong'],s['hold']),
                                 (count,count-errors,errors,0))
                self.assertEqual(s['later_withdrawals'],errors)
                self.assertEqual(series['lost_approval']['checked']['hold'],count)
                for mode in a.MODES:
                    for m in series[mode].values():
                        self.assertEqual(m['right']+m['wrong']+m['hold'],count)
                        self.assertEqual(m['right'],sum(m[k] for k in
                                         ['within','adjacent','outside','unknown_stay']))
            r = group['initial']['intact']['checked']
            self.assertEqual((r['within'],r['adjacent']), (within,adj))
        self.assertEqual(data['first']['initial']['intact']['checked']['later_seconds'],[4959,38499])
        self.assertEqual(data['second']['initial']['intact']['checked']['later_seconds'],[869,5057])

    def test_delays_and_drops(self):
        data = a.report()
        for g,part,mode,m0,m1 in [
                ('first','initial','lost_approval',(0,1,28),(0,0,29)),
                ('second','initial','lost_approval',(0,2,22),(0,0,24)),
                ('first','all','lost_approval',(0,9,30),(0,0,39)),
                ('second','all','lost_approval',(0,11,23),(0,0,34)),
                ('first','initial','60s',(23,6,0),(23,6,0)),
                ('second','initial','60s',(0,3,21),(0,1,23)),
                ('second','all','60s',(1,12,21),(1,3,30))]:
            for key,expected in [('latest',m0),('checked',m1)]:
                row = data[g][part][mode][key]
                self.assertEqual((row['right'],row['wrong'],row['hold']),expected)

    def test_exact_review_withdrawn_only_after_first_exit_in_all_twelve(self):
        events,timeline = a.source.load()
        for group,expected in [(a.source.FIRST,(6,4,29643)),(a.source.SECOND,(6,8,4022))]:
            margins = []
            for row,tl in zip(events,timeline,strict=True):
                if row['n'] not in group:
                    continue
                first = min(a.epoch(e[1]) for e in tl['events'] if e[0]=='added_to_merge_queue')
                stop = min(a.epoch(e[1]) for e in tl['events'] if e[0]=='removed_from_merge_queue')
                rec = estimate(a.restore(row['reviews'],tl['dismissals']),cut=first)
                if rec.revision!=row['head']:
                    lost, = [a.epoch(d[0]) for d in tl['dismissals'] if d[3]==rec.revision
                             and a.epoch(d[2])==first-rec.age]
                    margins.append(lost-stop)
            self.assertEqual((len(margins),min(margins),max(margins)),expected)
