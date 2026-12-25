"""Verify the role constraints and the published totals without raw bundles."""
from collections import Counter
from itertools import product
import json
import unittest

import bounds135 as b


def event(at,status=200,ms=0.1,received=None):
    return {'occurred_s':at,'received_s':at if received is None else received,
            'method':'GET','status':status,'latency_ms':ms,'target':'test','path':'item','bytes':1}


def reply(at,client,ms=5,status=200):
    return {'time_s':at,'actor':client,'status':status,'latency_ms':ms}


def enumerate_all(events,clients):
    # Independent exhaustive enumeration of assignments on complete small traces.
    out={i:set() for i in events}
    for path in product(b.ACTORS,repeat=len(events)):
        valid=True
        for actor in b.ACTORS:
            assigned=[events[i] for i,a in enumerate(path) if a==actor]
            returns=[c for c in clients if c['actor']==actor]
            if len(assigned)!=len(returns):
                valid=False
                break
            prev=0
            for e,c in zip(assigned,returns,strict=True):
                x,y=b.seconds(e['occurred_s']),b.seconds(e['received_s'])
                z=b.seconds(c['time_s'])
                u,v=b.duration(e['latency_ms']),b.duration(c['latency_ms'])
                valid &= (prev<y<z and x-prev>=u and v<=z-prev and v>=u+y-x
                          and c['status']==e['status'])
                prev=z
        if valid:
            for i,a in enumerate(path):
                out[i].add(a)
    return out


class Timing(unittest.TestCase):
    def test_equal_status_and_nested_duration(self):
        a,c=b.ACTORS
        events={0:event(.020,ms=8),1:event(.021)}
        clients=[reply(.022,a,5),reply(.023,c,15)]
        ordered=b.prepare(events,clients)
        prior=b.assign(ordered,0,0)
        self.assertEqual(prior,{0:('ambiguous',None),1:('ambiguous',None)})
        actual=b.assign(ordered,1,0)
        self.assertEqual(actual,{0:(c,22000000),1:(a,22000000)})
        self.assertEqual(b.assign(ordered,1,3*b.MS),prior)
        returns={a:[22000000],c:[23000000]}
        self.assertEqual(b.early(events,24000000,actual,returns),(1,0))
        # Both endpoints can be resolved on the first return. It is not
        # necessary for both lines to have finished by that instant.
        hidden=b.count(events,22000000,prior,actual)
        self.assertEqual(hidden['ambiguous_by_horizon'],2)
        self.assertEqual(hidden['resolved_after_horizon'],2)
        self.assertEqual(b.count(events,21000000,prior,actual)['n'],1)

    def test_start_is_not_time_minus_duration(self):
        a,c=b.ACTORS
        # The true request might have returned long before its registration.
        # Dereferencing t - duration as a precise start would reject event 0.
        events={0:event(.007,ms=.1)}
        chronology=b.prepare(events,[reply(.020,a,3)])
        self.assertEqual(b.assign(chronology,2,0)[0],(a,20000000))
        self.assertEqual(b.assign(chronology,1,0)[0],(a,20000000))

    def test_previous_return_and_full_assignment(self):
        a,c=b.ACTORS
        events={0:event(.010),1:event(.013,ms=2),2:event(.014)}
        clients=[reply(.012,a,3),reply(.015,c,4),reply(.016,a,3)]
        chronology=b.prepare(events,clients)
        self.assertEqual(b.assign(chronology,0,0)[1],('ambiguous',None))
        self.assertEqual(b.assign(chronology,2,0)[1],(c,13000000))
        for statuses in product((200,401),repeat=3):
            for i,status in enumerate(statuses):
                events[i]['status']=status
            clients[0]['status'],clients[1]['status'],clients[2]['status']=statuses
            variants=enumerate_all(events,clients)
            actual=b.assign(b.prepare(events,clients),2,0)
            for i,options in variants.items():
                self.assertEqual(actual[i][0],next(iter(options)) if len(options)==1 else 'ambiguous')

    def test_invalid_inputs(self):
        a,c=b.ACTORS
        for rows in ([reply(.01,a)],[reply(.021,c,status=401)],[],[reply(.024,c,ms=-1)]):
            with self.assertRaises(ValueError):
                b.assign(b.prepare({0:event(.01)},rows),2,0)
        # The delay to collector acceptance must fit inside the client measurement.
        line=b.prepare({0:event(.01,received=.016)},[reply(.017,a,ms=5)])
        self.assertEqual(b.assign(line,1,0)[0],(a,17000000))
        with self.assertRaises(ValueError):
            b.assign(line,2,0)

    def test_aggregate_constraints(self):
        data=json.loads((b.HERE/'bounds135_result.json').read_bytes())
        self.assertEqual(set(data),set(b.HORIZONS))
        total=Counter()
        for key,d in data.items():
            prior=d['results']['order']
            best=d['results']['nested']
            self.assertEqual(d['horizon_s'],b.HORIZONS[key])
            self.assertEqual(d['archive'],(b.SCHEDULES[key][1] if key=='r04' else b.ARCHIVES[key][1]))
            self.assertEqual(set(d['results']),set(b.RULES))
            self.assertEqual(prior['n']+d['excluded'],d['all_direct'])
            self.assertEqual(prior['resolved_at_registration'],0)
            self.assertEqual([d['results'][k]['ambiguous_by_horizon'] for k in
                              ('nested','nested_1us','nested_100us','nested_1ms')],
                             sorted(d['results'][k]['ambiguous_by_horizon'] for k in
                                    ('nested','nested_1us','nested_100us','nested_1ms')))
            for row in d['results'].values():
                self.assertTrue(set(b.FIELDS_OUT)<=set(row))
                self.assertEqual(row['n'],prior['n'])
                self.assertEqual(row['ambiguous']+row['resolved_after_horizon'],
                                 row['ambiguous_by_horizon'])
                self.assertEqual(row['ambiguous']+row['resolved_extra'],prior['ambiguous'])
                self.assertEqual(row['ambiguous_by_horizon']+row['resolved_extra_by_horizon'],
                                 prior['ambiguous_by_horizon'])
                self.assertEqual(row['ambiguous_reads_by_horizon']+row['resolved_extra_reads_by_horizon'],
                                 prior['ambiguous_reads_by_horizon'])
                self.assertEqual(row['resolved_at_registration']+row['ambiguous_at_registration'],
                                 prior['n'])
                self.assertLessEqual(row['runs_improved'],d['runs'])
                self.assertLessEqual(row['paired_reads'],best['paired_reads'])
                self.assertLessEqual(row['paired_before_own_return'],row['paired_reads'])
                self.assertLessEqual(row['resolved_at_registration'],row['before_own_return'])
                self.assertLessEqual(row['before_own_return'],row['n']-row['ambiguous_by_horizon'])
            total.update(best)
        self.assertEqual(total['n'],272604)
        self.assertEqual(total['resolved_extra_by_horizon'],300)
        self.assertEqual(total['ambiguous_by_horizon'],2717)
        self.assertEqual(total['paired_before_own_return'],3)
