"""Small offline request histories and checks of the published aggregates."""
from collections import Counter, defaultdict
import unittest

import capture151 as cap
import score151 as score


URL = 'https://service.invalid/job?id=7'


def accepted(target=URL):
    return dict(RequestUri='https://service.invalid/jobs', RequestMethod='POST',
                StatusCode=202, ResponseHeaders={'Operation-Location': target})


def query(state='Running', code=200, target=URL):
    return dict(RequestUri=target, RequestMethod='GET', StatusCode=code,
                ResponseBody={'status': state})


def rows(entries):
    return [(i, 0, str(i), 's', 's', 0, obj, verb, code, None, None, addr, monitor, active)
            for i, (verb, obj, code, addr, monitor, active) in enumerate(cap.project(entries), 1)]


class ObservationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = cap.p.models()

    def observe(self, entries, lost=(), progress=True):
        hidden = [i in lost for i in range(len(entries))]
        return cap.replay(rows(entries), self.model, hidden, progress=progress)

    def test_only_explicit_prior_progress(self):
        for value in ('Running', 'NOTSTARTED', 'InProgress', 'Queued', 'pending'):
            self.assertTrue(cap.project([query(value)])[0][-1])
        for row in (query(None), query(True), query('Succeeded'), query('running', 204),
                    query('pending', 205), query('queued', 404), accepted()):
            self.assertFalse(cap.project([row])[0][-1])

    def test_endpoint_is_stricter_than_base_resource(self):
        a, b = cap.project([query(), query(target=URL+'0')])
        self.assertEqual(a[1], b[1])
        self.assertNotEqual(a[3], b[3])
        for target in ('/job', URL+'#part', 'https://user@service.invalid/job'):
            with self.assertRaises(ValueError):
                cap.project([query(target=target)])
        duplicate = accepted()
        duplicate['ResponseHeaders']['operation-location'] = URL
        self.assertIsNone(cap.project([duplicate])[0][4])

    def test_decision_precedes_current_response(self):
        prefix = [accepted()] + [query()] * 3
        baseline = self.observe(prefix + [query(), query()])
        self.assertEqual([x[6] for x in baseline], [False, False, True, True, True, True])
        for final in (query('Succeeded'), query(code=204), query(code=404)):
            altered = self.observe(prefix + [final, query()])
            self.assertEqual(altered[:-1], baseline[:-1])
            self.assertFalse(altered[-1][6])
        missing = self.observe(prefix + [query(), query()], lost={4})
        self.assertEqual(missing[:-1], baseline[:-1])
        self.assertFalse(missing[-1][6])

    def test_poll_and_link_have_distinct_evidence(self):
        no_post = self.observe([query(), query()])
        self.assertEqual(no_post[-1][5:], (True, False, False))
        for other in (URL+'0', 'https://other.invalid/job?id=7'):
            unlinked = self.observe([accepted(other), query(), query()])
            self.assertEqual(unlinked[-1][5:], (True, True, False))
        changed = self.observe([accepted(), query(), query(target=URL+'0')])
        self.assertEqual(changed[-1][5:], (False, False, False))

    def test_base_reproduced_and_poll_only_widens(self):
        entries = [accepted()] + [query()] * 6
        original = cap.a.replay([x[:11] for x in rows(entries)], self.model)
        current = self.observe(entries)
        self.assertEqual(score.triples(current, 0), original)
        self.assertTrue(any(x[0] != x[2] for x in current))
        for base, repeat, poll, strict, force, r, p, s in current:
            self.assertEqual((repeat, poll, strict), (base | r, base | p, base | s))
            self.assertEqual(force, 1 if p else base)

    def test_missing_status_and_missing_progress_are_different(self):
        entries = [accepted()] + [query()] * 6
        masked = self.observe(entries, progress=False)
        self.assertTrue(any(r[5] for r in masked))
        for condition in (masked, self.observe(entries, lost={0}), self.observe(entries, lost={1})):
            for r in condition:
                self.assertEqual(r[2:5], (r[0],) * 3)
                self.assertFalse(r[6] or r[7])
        absent = self.observe(entries, lost=set(range(len(entries))))
        self.assertTrue(all(r[:5] == (63,) * 5 and not any(r[5:]) for r in absent))


class AccountingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = cap.read('score151')
        cls.groups = cls.results['groups']

    def test_restoring_membership_is_not_singleton_success(self):
        stats = defaultdict(Counter)
        before = score.triples([(2,), (6,), (1,), (2,)], 0)
        after = score.triples([(3,), (7,), (1,), (3,)], 0)
        c = score.aggregate(stats, 'group', [0, 0, 0, 1], before, after)
        self.assertEqual(c, stats['group'])
        self.assertEqual((c['right'], c['recovered'], c['gain'], c['loss']), (1, 2, 0, 1))
        self.assertEqual((c['ambiguous'], c['wrong_single'], c['excluded']), (3, 0, 0))

    def test_seal_and_historical_baselines(self):
        self.assertEqual(self.results['lock'], score.LOCK)
        self.assertEqual(cap.digest(cap.HERE/'sealed151b.json'), score.LOCK)
        self.assertEqual(cap.digest(cap.HERE/'score149.json'), score.PRIOR)
        self.assertEqual(cap.read('sealed151b')['cases'], cap.read('sealed151')['cases'])
        prior = cap.read('score149')
        for mode in cap.a.old.MODES:
            stem = 'archive/' + mode
            self.assertEqual(self.results['pairs'][stem+'/base'], prior['pairs'][stem+'/split'])
            for suffix in ('', *(f'/q{i}' for i in range(6))):
                expected = prior['groups'][stem+'/split'+suffix]
                current = self.groups[stem+'/base'+suffix]
                self.assertEqual(expected, {k: current[k] for k in expected})
        previous = prior['groups']['public/clean/split']
        self.assertEqual(previous, {k: self.groups['old/clean/base'][k] for k in previous})

    def test_partitions_and_conservation(self):
        for prefix, flags in self.results['flags'].items():
            base = self.groups[prefix+'/base']
            self.assertLessEqual(flags['strict'], flags['poll'])
            self.assertLessEqual(flags['poll'], flags['repeat'])
            for method in cap.METHODS:
                key = prefix+'/'+method
                c = self.groups[key]
                parts = [v for k, v in self.groups.items() if k.startswith(key+'/')]
                for field in c:
                    self.assertEqual(c[field], sum(v[field] for v in parts), (key, field))
                self.assertEqual(c['n'], c['right']+c['wrong_single']+c['ambiguous'])
                self.assertEqual(c['excluded'], base['excluded']-c['recovered']+c['new_exclusion'])
                self.assertEqual(c['right'], base['right']+c['gain']-c['loss'])
                if method != 'force':
                    self.assertEqual((c['gain'], c['new_exclusion']), (0, 0))
                if method in ('poll', 'strict', 'force') and prefix.endswith(('/empty', '/no_progress')):
                    self.assertEqual(c, base)

    def test_control_criteria_are_per_call_and_per_task(self):
        tasks = self.results['tasks']
        for key, passed in self.results['criteria'].items():
            ref = key.rsplit('/', 1)[0]+'/base'
            self.assertEqual(passed, self.groups[key]['excluded'] < self.groups[ref]['excluded']
                             and self.groups[key]['loss'] == 0
                             and tasks[key]['with_exclusion'] < tasks[ref]['with_exclusion'])
        self.assertEqual([self.groups[k]['excluded'] for k in
                          ('new/clean/base', 'new/clean/poll', 'new/tenth/poll')], [133, 0, 29])
        self.assertEqual(tasks['new/clean/poll']['all_correct'], 0)
        self.assertEqual(self.groups['archive/clean/poll'], self.groups['archive/clean/base'])
        self.assertEqual(self.groups['archive/clean/repeat']['loss'], 11)
