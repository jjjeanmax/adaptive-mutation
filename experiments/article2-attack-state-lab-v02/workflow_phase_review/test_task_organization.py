"""Software isolation checks. Invented identifiers, labels and clock values."""
from itertools import product
import json
from types import SimpleNamespace
import unittest

from . import task_cohort as joint
from .task_organization import OrganizationObserver, PROFILE
from .test_task_cohort import ALL, KEY, SOURCES, PHASES, cut, sample, roster, token_claim


def enrolled(org):
    return dict(organization_id=org, roster=roster(), sources=SOURCES)


def start(org='east', ns=9):
    clock = SimpleNamespace(domain=KEY[4], ns=ns)
    clock.now_ns = lambda: clock.ns
    return OrganizationObserver(org, enrolled(org), clock), clock


def put(observer, events, org='east', sender=None):
    for event in events:
        line = json.dumps(dict(organization_id=org, event=event)).encode()
        if not observer.submit(sender if sender is not None else org, line):
            return False
    return True


def results(observer, clock, org='east'):
    clock.ns = 31
    records = list(observer.observe())
    assert len(records) == 3
    assert all(r['profile'] == PROFILE and r['organization_id'] == org
               and not r['decision']['automatic_defender_action_authorized']
               and r['decision']['issued_ns'] == 31 for r in records)
    return [r['decision'] for r in records if r['decision']['task_id'] == KEY[-1]]


class IsolationTests(unittest.TestCase):
    def test_complementary_ordinary_and_incident_records(self):
        for p,q in (('q0','q3'), ('q3','q0')):
            local = [r for r in sample(p) if r['source_id'] not in ('orders','anchors')]
            foreign = [r for r in sample(q) if r['source_id'] in ('orders','anchors')]
            # Demonstrate what goes wrong if the organization was already
            # erased upstream. Neither source has sufficient evidence alone.
            self.assertEqual(cut(joint.Cohort([KEY],SOURCES),10,local,foreign)[0]['phases'], [q])
            a, ca = start()
            b, cb = start('west')
            self.assertTrue(put(a,local))
            self.assertTrue(put(b,foreign,'west'))
            for row in results(a,ca)+results(b,cb,'west'):
                self.assertEqual(row['phases'],ALL)
                self.assertIsNone(row['valid_until_ns'])

    def test_colliding_keys_with_independent_clocks(self):
        for p,q in product(PHASES,repeat=2):
            with self.subTest(p=p,q=q):
                a, ca = start()
                b, cb = start('west')
                self.assertTrue(put(a,sample(p)))
                self.assertTrue(put(b,sample(q),'west'))
                ra = results(a,ca)
                self.assertEqual(cb.ns,9)
                rb = results(b,cb,'west')
                self.assertEqual(ra[0]['phases'],[p])
                self.assertEqual(rb[0]['phases'],[q])

    def test_missing_one_source_foreign_record_cannot_complete(self):
        for phase in PHASES:
            rows = sample(phase)
            self.assertEqual(len(rows),14)
            for missing in rows:
                with self.subTest(phase=phase,source=missing['source_id']):
                    a, ca = start()
                    b, cb = start('west')
                    local = [e for e in rows if e is not missing]
                    self.assertTrue(put(a,local))
                    self.assertTrue(put(b,[missing],'west'))
                    self.assertEqual(results(a,ca)[0]['phases'],ALL)
                    self.assertEqual(results(b,cb,'west')[0]['phases'],ALL)

    def test_transport_and_record_must_both_match(self):
        for org,sender in (('east','west'), ('west','east'), ('west','west'), ('East','east')):
            for ns in (9,10,11,20):
                with self.subTest(org=org,sender=sender,ns=ns):
                    observer, clock = start()
                    self.assertTrue(put(observer,sample('q3')))
                    clock.ns = ns
                    self.assertEqual(put(observer,[sample('q5')[0]],org,sender),sender=='east')
                    rows = results(observer,clock)
                    for t,row in zip((10,20),rows):
                        self.assertEqual(row['phases'],ALL if ns<t else ['q3'])
                        if ns<t:
                            self.assertIsNone(row['valid_until_ns'])
                            self.assertEqual(row['evidence_ids'],[])

    def test_bad_event_does_not_invalidate_other_organization(self):
        for bad in (b'{}',b'\xff',b'{"organization_id":"east","organization_id":"east","event":{}}',
                    b'{"organization_id":"east","event":1e999}',json.dumps(sample('q0')[0]).encode(),
                    b'x'*100000):
            a, ca = start()
            b, cb = start('west')
            self.assertTrue(put(a,sample('q0')))
            self.assertTrue(put(b,sample('q5'),'west'))
            a.submit('east',bad)
            self.assertEqual(results(a,ca)[0]['phases'],ALL)
            self.assertEqual(results(b,cb,'west')[0]['phases'],['q5'])

    def test_local_conflict_and_repeated_consumer(self):
        a, clock = start()
        self.assertTrue(put(a,sample('q5')+[token_claim('queue')]))
        row = results(a,clock)[0]
        self.assertEqual(row['phases'],ALL)
        self.assertIn('shared_operation_token',row['conflicts'])
        with self.assertRaises(ValueError):
            list(a.observe())

    def test_foreign_enrollment_and_clock(self):
        for org in ('',' East','East','еast','east/other','east\n','a'*64,False):
            with self.assertRaises(ValueError):
                start(org)
        for cfg,domain in ((enrolled('west'),KEY[4]), (enrolled('east'),'other')):
            with self.assertRaises(ValueError):
                OrganizationObserver('east',cfg,SimpleNamespace(domain=domain))


if __name__ == '__main__':
    unittest.main()
