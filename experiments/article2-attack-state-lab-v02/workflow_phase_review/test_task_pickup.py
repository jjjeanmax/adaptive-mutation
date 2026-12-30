"""Software tests only. All scopes, times, reviews and phases are invented."""
from dataclasses import replace
from itertools import product
import unittest

from . import test_task_lineage as t
from .task_pickup import Offer, Pickup, PickupPolicy, Snapshot
from .task_revision_check import Review, attested

POLICY = PickupPolicy('broker', 'worker', 'worker-id', 16)
YES = Review('person', 'v', 'APPROVED', 0, True)


def events(phase, version=1, multiple=True):
    batch = t.sample(phase, version)
    owner = t.find(batch, 'owner')
    # Distinct ticks for approval, issue, pickup, worker start and use.
    owner['asof_ns'] += 2
    start = owner['asof_ns']
    edge, = t.find(batch, 'dispatch')['items']
    proc, = t.find(batch, 'process')['items']
    proc['started_ns'] = start-1
    t.find(batch,'anchors')['items'][0]['confirmed_ns'] = start+1
    a = Offer('slot', 'v', edge['root'], edge['job'], 'author', start-3, (YES,))
    w = Pickup('slot', 'v', proc['process'], 'worker-id', start-2)
    offers = (a,)
    if multiple:
        b = replace(a, slot='second', root='job-'+str(version)+'-control', job='job'+str(version))
        t.find(batch, 'process')['items'].append(dict(proc,root=b.root,process='proc'+str(version)))
        offers = (a, b)
        t.find(batch, 'dispatch')['items'].append(dict(edge, root=b.root, job=b.job))
    issued = Snapshot(t.KEY, owner['operation_id'], version, start, True, offers)
    return batch, issued, replace(issued, rows=(w,))


def observer(policy=POLICY):
    return t.TaskPhaseObserver(t.KEY, t.SOURCES, measured_work=True, pickup_policy=policy)


def intake(o, batch, issued, worker, arrival=9):
    t.feed(o, batch, arrival)
    for s, frame in [('broker', issued), ('worker', worker)]:
        if frame is not None:
            o.receive_pickup(s+str(arrival), s, frame, arrival)


def decide(batch, issued, worker, policy=POLICY):
    o = observer(policy)
    intake(o, batch, issued, worker)
    return o.decide(10)


class TestPickup(unittest.TestCase):
    def test_six_by_six_with_two_offers(self):
        for a,b in product(t.PHASES, repeat=2):
            o = observer(replace(POLICY, require_review=True))
            for v, p in enumerate((a,b),1):
                batch, broker, worker = events(p,v)
                intake(o, batch, replace(broker, rows=broker.rows[::-1]), worker, 10*v-1)
                row = o.decide(10*v)
                self.assertEqual(row['phases'], [p], row)
                self.assertFalse(row['automatic_defender_action_authorized'])
                self.assertEqual(row['valid_until_ns'], 10*v+10)
                self.assertFalse(t.link.supported(row))
                self.assertTrue(t.support_blocks(dict(row, type='decision',
                                                     observer_profile=t.task_stream.WORK_VERSION)))

    def test_counterfactual_without_new_source(self):
        for p in t.PHASES:
            batch, b, w = events(p)
            expected = ['q0', 'q3' if p=='q0' else p]
            self.assertEqual(t.decide(batch)['phases'], expected)
            self.assertEqual(decide(batch, b, None)['phases'], expected)
            self.assertEqual(decide(batch, None, w)['phases'], expected)
            self.assertEqual(decide(batch, b, w)['phases'], [p])

    def test_missing_and_mismatch_preserve_routine(self):
        batch, b, w = events('q3',multiple=False)
        x, = w.rows
        for bad in [None, replace(w, token='other'), replace(w,version=2),
                    replace(w,complete=False),replace(w,rows=(x,x)),
                    replace(w,rows=()),replace(w,asof=5),
                    *(replace(w,rows=(replace(x,**k),)) for k in [
                        dict(revision='old'),dict(process='alien'),dict(acquired=0),
                        dict(acquired=1),dict(acquired=3),dict(acquired=4),
                        dict(actor='other'),dict(slot='foreign')])]:
            self.assertEqual(decide(batch,b,bad)['phases'], ['q0','q3'])
        offer, = b.rows
        for bad in [replace(b,rows=(offer,offer)),replace(b,rows=()),
                    replace(b,rows=(replace(offer,sent=2),))]:
            self.assertEqual(decide(batch,bad,w)['phases'], ['q0','q3'])

    def test_shared_origin_error_in_both_channels(self):
        for p in t.PHASES:
            batch, b, w = events(p,multiple=False)
            for s in ('dispatch','process'):
                t.find(batch,s)['items'][0]['root'] = 'job-1-control'
            self.assertNotIn(p,t.decide(batch)['phases'])
            self.assertEqual(decide(batch,b,w)['phases'],['q0','q3' if p=='q0' else p])
            # If the broker shares that error, no protection can be inferred.
            forged = replace(b,rows=(replace(b.rows[0],root='job-1-control'),))
            self.assertNotIn(p,decide(batch,forged,w)['phases'])

    def test_review_is_a_scoped_veto_only(self):
        for p in ('q0','q3'):
            batch,b,w = events(p, multiple=False)
            a, = b.rows
            policy = replace(POLICY, require_review=True)
            for r in [(),(replace(YES,eligible=False),),(replace(YES,reviewer='worker-id'),),
                      (replace(YES,revision='stale'),),(replace(YES,reviewer='author'),),
                      (replace(YES,submitted=2),),(replace(YES,state='DISMISSED'),)]:
                bad = replace(b,rows=(replace(a,reviews=r),))
                self.assertEqual(decide(batch,bad,w,policy)['phases'],
                                 ['q0','q3'] if p=='q0' else [p])
                self.assertEqual(decide(batch,bad,w)['phases'],[p])

    def test_no_retroactive_or_duplicate_receipt(self):
        o = observer()
        batch, b, w = events('q4',multiple=False)
        intake(o,batch,b,None)
        o.receive_pickup('x','worker',w,10)
        self.assertEqual(o.decide(10)['phases'], ['q0','q4'])
        self.assertEqual(o.decide(11)['phases'], ['q4'])
        with self.assertRaises(ValueError):
            o.receive_pickup('x','worker',w,11)
        with self.assertRaises(ValueError):
            o.receive_pickup('y','worker',w,10)
        o.receive_pickup('z','worker',replace(w,complete=False),11)
        self.assertEqual(o.decide(12)['phases'], ['q0','q4'])

    def test_only_the_local_pickup_changes(self):
        for p, flip, reverse in product(t.PHASES[1:], (False,True), (False,True)):
            batch, b, w = events(p)
            a, alt = b.rows
            if flip:
                t.find(batch,'orders')['items'][0]['root'] = a.root
                t.find(batch,'anchors')['items'][0]['root'] = alt.root
            if reverse:
                b = replace(b,rows=(alt,a))
                t.find(batch,'process')['items'].reverse()
            alt_worker = replace(w,rows=(replace(w.rows[0],slot=alt.slot,process='proc1'),))
            self.assertEqual(t.decide(batch)['phases'], ['q0',p])
            self.assertEqual(decide(batch,b,None)['phases'], ['q0',p])
            self.assertEqual(decide(batch,b,w)['phases'], ['q0' if flip else p])
            self.assertEqual(decide(batch,b,alt_worker)['phases'], [p if flip else 'q0'])
            crossed = replace(w,rows=(replace(w.rows[0],slot=alt.slot),))
            self.assertEqual(decide(batch,b,crossed)['phases'], ['q0',p])

    def test_change_at_or_after_pickup(self):
        batch, b, w = events('q0',multiple=False)
        policy = replace(POLICY,require_review=True)
        for t0 in [2,3,4]:
            bad = replace(YES,state='CHANGES_REQUESTED',submitted=t0)
            a = replace(b.rows[0],reviews=(YES,bad))
            self.assertEqual(decide(batch,replace(b,rows=(a,)),w,policy)['phases'], ['q0','q3'])

    def test_expiry_and_no_reuse_across_versions(self):
        o = observer(replace(POLICY,max_age_ns=7))
        batch,b,w = events('q1')
        intake(o,batch,b,w)
        self.assertEqual(o.decide(10)['valid_until_ns'], 11)
        self.assertEqual(o.decide(11)['phases'], ['q0','q1'])
        batch2,b2,w2 = events('q5',2,multiple=False)
        intake(o,batch2,b2,None,19)
        self.assertEqual(o.decide(20)['phases'], ['q0','q5'])

    def test_distinct_observers(self):
        for s in [' owner ', 'WORKER', 'process']:
            with self.assertRaises(ValueError):
                observer(replace(POLICY,issuer=s))
        _,b,w = events('q1')
        for s, f in [('worker',b),('broker',w),('unknown',w),
                     ('worker',replace(w,key=t.KEY[:-1]+('other',))),
                     ('worker',replace(w,version=True))]:
            with self.assertRaises(ValueError):
                observer().receive_pickup('ref',s,f,9)

    def test_dissent_and_clock(self):
        def result(*rs):
            return attested('v','author','executor',5,rs)
        no = replace(YES,state='CHANGES_REQUESTED',submitted=1)
        self.assertFalse(result(YES,no))
        self.assertFalse(result(no,replace(YES,submitted=1)))
        self.assertFalse(result(YES,replace(no,reviewer='someone')))
        self.assertTrue(result(replace(YES,submitted=2),no))
        self.assertTrue(result(YES,replace(no,submitted=6)))
        self.assertFalse(result(YES,replace(no,submitted=5)))
