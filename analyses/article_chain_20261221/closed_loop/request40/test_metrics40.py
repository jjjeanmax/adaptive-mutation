"""Synthetic paired clocks, role quotas and response faults. No external data."""
import json
from unittest import TestCase

from metrics40 import AGE, EXTRA, MODES, OLD, PHASES, RULES, STAGES, quantiles, summary


def examples(modes=MODES, repeats=1):
    result = []
    for mode in modes:
        for i in range(repeats):
            for j in range(5):
                session = f'{mode}-{i}-{j}'
                for v in range(2):
                    for task in range(2):
                        role = PHASES[1+(j+v)%5] if task else 'q0'
                        key = [session, 'epoch', str(task), f'{session}-{task}-{v}', str(v+1)]
                        result.append(dict(key=key, mode=mode, q=role, same=not v,
                                           query=bool(task), sent_query=bool(task),
                                           latency=4 if task else None, initial_issue=2,
                                           initial_receipt=3, initial_age=4, issue=9, receipt=10, age=11,
                                           **{stage:{rule:[role] for rule in RULES} for stage in STAGES}))
    return result


class SummaryTests(TestCase):
    def test_strata_and_pairing(self):
        result = summary(examples())
        json.dumps(result, allow_nan=False)
        for k,modes in [('old', OLD), ('extra', EXTRA), ('full', MODES)]:
            group = result[k]
            n = len(modes)
            self.assertEqual(group['operations'],20*n)
            self.assertEqual(group['queries']['sent'],10*n)
            self.assertEqual(group['timing']['latency']['n'],10*n)
            self.assertEqual(group['timing']['added']['peer_only']['n'],10*n)
            self.assertEqual(group['timing']['added']['own']['p95'],7)
            for rule in RULES:
                self.assertTrue(group[rule]['passed'])
                counts = group[rule]['applied']['counts']
                self.assertEqual(counts['same'],[10*n,0,0])
                self.assertEqual(counts['different'],[10*n,0,0])
                self.assertEqual(counts[modes[0]+'_q1'],[2,0,0])
                self.assertEqual(counts['same_q0'],[5*n,0,0])
                transitions = group[rule]['transitions']
                self.assertEqual(transitions['changes']['both'],5*n)
                self.assertEqual(transitions['by_pair']['q1->q2'],[n,n])
                self.assertEqual(transitions['max_delay_ns'],11 if rule=='confirmed' else 4)

    def test_strict_deadline_no_backdating_or_missing_denominator(self):
        rows = examples()
        for row in rows[:2]:
            row['age'] = AGE
            row['applied']['confirmed'] = list(PHASES)
        group = summary(rows)['old']
        self.assertEqual(group['timing']['age']['late'],2)
        self.assertEqual(group['timing']['receipt']['late'],0)
        self.assertEqual(group['queries']['late_after_query'],1)
        self.assertTrue(group['blind']['passed'])
        self.assertTrue(group['direct']['passed'])
        self.assertTrue(group['confirmed']['received']['passed'])
        self.assertEqual(group['confirmed']['applied']['counts'][OLD[0]+'_q1'],[1,0,1])
        self.assertFalse(group['confirmed']['passed'])
        self.assertEqual(group['confirmed']['transitions']['by_mode'][OLD[0]], [4,5])

    def test_local_exclusion_budget_exact_boundary(self):
        rows = examples(repeats=10)
        group = [r for r in rows if r['mode']==EXTRA[0] and r['q']=='q2']
        self.assertEqual(len(group),20)
        group[0]['applied']['confirmed'] = ['q0']
        for r in group[1:4]:
            r['applied']['confirmed'] = ['q0','q2']
        out = summary(rows)['full']['confirmed']
        self.assertTrue(out['passed'])
        self.assertEqual(out['applied']['counts'][EXTRA[0]+'_q2'], [16,1,3])
        group[1]['applied']['confirmed'] = ['q0']
        result = summary(rows)
        self.assertFalse(result['extra']['confirmed']['passed'])
        self.assertTrue(result['old']['confirmed']['passed'])
        self.assertFalse(result['full']['confirmed']['passed'])
        self.assertEqual(result['full']['confirmed']['applied']['passed_phases'],list(PHASES))

    def test_nonzero_transitions_are_separate_from_correct_operations(self):
        rows = examples(repeats=5)
        for mode in MODES:
            for role in PHASES[1:]:
                # Mask one first and one second version from different sessions.
                endpoints = [r for r in rows if r['mode']==mode and r['q']==role]
                for version in ('1','2'):
                    candidates = [r for r in endpoints if r['key'][4]==version]
                    candidates[int(version)-1]['applied']['confirmed'] = [role,'q0']
        out = summary(rows)['full']['confirmed']
        self.assertTrue(out['applied']['passed'])
        self.assertEqual(out['transitions']['changes']['both'],15*len(MODES))
        self.assertFalse(out['passed'])

    def test_missing_query_not_zero_latency(self):
        rows = examples()
        for r in rows:
            r.update(sent_query=False, latency=None)
        group = summary(rows)['full']
        self.assertEqual(group['queries']['skipped'], len(rows)//2)
        self.assertEqual(group['timing']['latency'],dict(n=0,p50=None,p95=None,p99=None,max=None))
        self.assertEqual(group['timing']['added']['neither']['n'], len(rows))

    def test_paired_counts_distinguish_repair_and_new_error(self):
        rows = examples()
        rows[0]['applied']['direct'] = ['q1']
        rows[1]['applied']['confirmed'] = ['q0']
        rows[2]['applied']['confirmed'] = list(PHASES)
        rows[3]['applied']['blind'] = list(PHASES)
        out = summary(rows)['old']['paired']
        self.assertEqual(out['direct'][OLD[0]], [[17,1,1],[1,0,0],[0,0,0]])
        self.assertEqual(out['blind'][OLD[0]], [[17,1,1],[0,0,0],[1,0,0]])
        self.assertEqual(out['direct']['same'][1][0], 1)
        self.assertEqual(out['blind']['different'][2][0], 1)

    def test_bad_pair_or_exchange_fails(self):
        for field, value in [('latency',1), ('sent_query',True), ('age',1)]:
            rows = examples()
            rows[0][field] = value
            with self.assertRaises(ValueError):
                summary(rows)
        rows = examples()
        rows[2],rows[3] = rows[3],rows[2]
        with self.assertRaises(ValueError):
            summary(rows)
        with self.assertRaises(ValueError):
            summary(examples()[:-1])
        self.assertFalse(summary(examples(OLD))['full']['confirmed']['passed'])

    def test_nearest_rank_even_and_odd(self):
        self.assertEqual(quantiles(range(100,0,-1)), dict(n=100,p50=50,p95=95,p99=99,max=100))
        self.assertEqual(quantiles([4,1,7])['p50'],4)
