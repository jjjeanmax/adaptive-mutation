from copy import deepcopy
from unittest import TestCase

from bounds import ceiling, history_check
from live import AGE, PHASES
from verify import ALL, CONDITIONS, HERE, SEALS, attest, load, pins, read, summary


class Recorded(TestCase):
    @classmethod
    def setUpClass(cls):
        cls.archives = {node:load(node) for node in SEALS}
        cls.results = {node:summary(rows) for node,rows in cls.archives.items()}

    def test_primary(self):
        for node,groups in self.results.items():
            first = node=='observed'
            for name,expected in (
                ('repeat',[4000,0,0] if first else [3970,0,30]),
                ('stress',[0,1200,400] if first else [0,1194,406]),
                ('full',[4000,1200,400] if first else [3970,1194,436])
            ):
                answer = groups[name]['direct']['applied']
                self.assertEqual(answer['counts']['total'],expected)
                self.assertEqual(answer['passed_phases'],list(PHASES) if name=='repeat' else [])
                self.assertEqual(answer['passed_modes'],sorted(CONDITIONS) if name!='stress' else [])
            self.assertEqual(groups['full']['cross']['applied']['counts']['total'],
                             [3200,400,2000] if first else [3174,398,2028])
            self.assertEqual(groups['full']['open']['applied']['counts']['total'],[0,0,5600])

    def test_both_ends(self):
        for node,groups in self.results.items():
            t = groups['full']['direct']['transitions']
            self.assertEqual(t['changes']['nonzero'],560)
            self.assertEqual(t['changes']['both'],400 if node=='observed' else 391)
            self.assertFalse(t['passed'])
            self.assertTrue(groups['repeat']['direct']['transitions']['passed'])

    def test_expiry_counts(self):
        for node,rows in self.archives.items():
            for field in ('issue','receipt','age'):
                self.assertEqual(sum(r[field]>=AGE for r in rows),0 if node=='observed' else 40)
            for r in rows:
                if r['age']>=AGE:
                    self.assertTrue(all(x==list(PHASES) for x in r['applied'].values()))

    def test_ceilings(self):
        for node,rows in self.archives.items():
            c = ceiling(rows)
            self.assertEqual((c['groups'],len(c['mixed']),c['min_total']),(100,20,4480))
            self.assertEqual((c['free'],c['with_caps'],c['max_routine_with_caps']),
                             (4400,3320,1600) if node=='observed' else (4369,3292,1589))
            self.assertLess(c['free'],c['min_total'])
            self.assertEqual({sig for _,sig,_,_ in c['mixed']},{'0000','1111','0001','1110'})

    def test_transport_of_unique_histories(self):
        for node,rows in self.archives.items():
            peer, = (r for other,r in self.archives.items() if node!=other)
            results = list(history_check(rows,peer))
            first = node=='observed'
            self.assertEqual([x['free'] for x in results],
                             [2200,2200,2384,2786] if first else [2190,2196,2358,2762])
            for r in results:
                self.assertEqual(sum(r['from_other_node'].values())+r['expired'],2800)
            self.assertEqual(results[-1]['from_other_node'],
                             dict(correct=62,wrong=56,tie=2,unseen=2680) if first
                             else dict(correct=60,wrong=54,tie=4,unseen=2666))

    def test_reduction_cannot_be_assumed(self):
        rows = self.archives['observed']
        # The qj budgets are now inflated by cloning expired qj examples.
        expired = [dict(r,age=AGE) for r in rows if r['q']!='q0']
        with self.assertRaisesRegex(ValueError,'multi-budget'):
            ceiling(rows+expired)


class Consistency(TestCase):
    @classmethod
    def setUpClass(cls):
        sessions,cls.db = read('observed',base=HERE,seals=SEALS,sources_for_run=pins,modes=ALL)
        cls.clean = next(s for s in sessions if s[0][2]=='clean')

    def setUp(self):
        spec,packets,refs,_ = deepcopy(self.clean)
        self.frame,self.ref = packets[0]['frame'],refs[0]
        self.link = self.frame['live']
        self.validate()

    def validate(self, mode='clean'):
        attest(mode,self.frame,self.ref,self.db[0],self.db[2])

    def test_unreported_initial_swap(self):
        a = self.link['grants'][0]
        a[1],a[2] = a[2],a[1]
        with self.assertRaisesRegex(ValueError,'initial handle'):
            self.validate()

    def test_hiding_a_loss(self):
        self.link['writes'].pop()
        with self.assertRaisesRegex(ValueError,'receipts'):
            self.validate()

    def test_contradictory_record(self):
        a = self.link['writes'][0]
        a[1] = 'missing'
        with self.assertRaisesRegex(ValueError,'worker link'):
            self.validate()

    def test_reassigned_reference(self):
        a,b = self.link['grants'][0][1:]
        mapping = self.ref['private']
        mapping[a],mapping[b] = mapping[b],mapping[a]
        with self.assertRaisesRegex(ValueError,'object and bytes'):
            self.validate(mode='bad_grant')

    def test_late_acquisition(self):
        self.link['seen'] = min(r['stamp'] for r in self.ref['records']['header'])
        with self.assertRaisesRegex(ValueError,'kernel time'):
            self.validate()
