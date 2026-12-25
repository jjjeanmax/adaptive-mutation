"""Synthetic-only tests for the separate consumer and first-use journal."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

import review157 as r
import test_assure151 as prior
from test_assure151 import digest, dump, sample


class Windows(unittest.TestCase):
    def test_strict_clock_crossings(self):
        def state(t, lower, upper):
            return r.timing(10,11,t,lower,upper,(50,60,70,80),2)
        self.assertEqual(state(20,23,25),('before','before'))
        self.assertEqual(state(21,23,25),('uncertain','uncertain'))
        self.assertEqual(state(26,23,25),('uncertain','uncertain'))
        self.assertEqual(state(27,23,25),('late','late'))
        self.assertEqual(state(12,23,25),('uncertain','uncertain'))
        self.assertEqual(state(52,None,None),('late','uncertain'))
        self.assertEqual(state(49,60,70),('uncertain','before'))

    def test_lower_is_evidence_for_success_upper_for_lateness(self):
        self.assertEqual(r.timing(0,1,2,3,None,(9,),0),('before','before'))
        self.assertEqual(r.timing(0,1,2,None,3,(9,),0),('uncertain','uncertain'))
        self.assertEqual(r.timing(0,1,3,None,3,(9,),0),('late','late'))
        self.assertEqual(r.timing(0,1,None,0,1,(None,),0),('late','late'))
        self.assertEqual(r.timing(0,None,2,3,4,(9,),0),('uncertain','uncertain'))
        self.assertEqual(r.timing(0,None,None,0,1,(9,),0),('uncertain','uncertain'))

    def test_each_strict_deadline(self):
        for i in range(4):
            for value,want in [(2,'late'),(3,'before'),(None,'uncertain')]:
                bounds = [10]*4
                bounds[i] = value
                self.assertEqual(r.timing(0,1,2,9,10,bounds,0),(want,'before'))
        deadline = 100 + r.clock.LIMIT
        for d,want in [(-1,'before'),(0,'late'),(1,'late')]:
            self.assertEqual(r.timing(100,101,deadline+d,deadline+10,deadline+11,
                                      (deadline+30,)*4,0),(want,'before'))

    def test_conjunction_not_micro_average(self):
        cells = {f'q{i}':dict(n=20,unverified=0,timely_applied=16,excluded=1)
                 for i in range(6)}
        self.assertTrue(r._thresholds(cells,True))
        self.assertIsNone(r._thresholds(cells,False))
        for field,value in [('timely_applied',15),('excluded',2),('unverified',1),('n',0)]:
            changed = dict(cells,q5=dict(cells['q5'],**{field:value}))
            self.assertFalse(r._thresholds(changed,True))


class Review(unittest.TestCase):
    def setUp(self):
        self.h = prior.Review()
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.collect()
        self.apps = [dict(x, applied=x['at']+2, use_low=x['at']+3, use_high=x['at']+4)
                     for x in self.h.receipts]

    def files(self):
        h = self.h
        return dict(stream=h.stream,completion=h.seal,masks=h.masks,
                    receipts=b''.join(map(dump,h.receipts)),
                    registry=b''.join(map(dump,h.registry)),intervals=dump(h.interval),
                    applications=b''.join(map(dump,self.apps)))

    def check(self,**changes):
        outcome = r.audit(dict(self.files(),**changes),0)
        self.assertIs(outcome['provenance_verified'],False)
        self.assertIs(outcome['complete'],False)
        self.assertIsNone(outcome['numeric_thresholds_met'])
        self.assertNotIn('r20',json.dumps(outcome))
        return outcome

    def test_replay_and_arrival_are_not_application(self):
        good = self.check()['phases']['q1']
        self.assertEqual((good['n'],good['before'],good['timely_applied']),(2,2,1))
        self.apps[-1].update(applied=24)
        late = self.check()['phases']['q1']
        self.assertEqual((late['timely_with_lifetime'],late['timely_applied']),(1,0))
        self.assertEqual((late['late'],late['first_use_late']),(1,1))
        self.apps[-1].update(applied=23)
        uncertain = self.check()['phases']['q1']
        self.assertEqual((uncertain['uncertain'],uncertain['first_use_uncertain']),(1,1))
        self.apps[-1].update(applied=21)
        self.assertEqual(self.check()['receipt_order_uncertain'],1)

    def test_no_missing_row_can_improve_denominator(self):
        self.apps.pop()
        out = self.check()
        self.assertEqual((out['missing_record'],out['missing_applied'],out['uncertain']),(1,1,1))
        self.assertEqual((out['phases']['q1']['n'],out['phases']['q1']['timely_applied']),(2,0))
        self.h.receipts[-1]['arrival']=25
        self.assertEqual(self.check()['late_without_applied'],1)
        self.h.registry.append(dict(self.h.registry[0],at=30,request='r30',finish=35,valid_until=35))
        out = self.check()
        self.assertEqual((out['total'],out['unverified'],out['phases']['q1']['n']),(3,1,3))

    def test_missing_receipt_and_lifetime(self):
        self.h.registry[-1]['valid_until']=None
        self.assertEqual(self.check()['phases']['q1']['timely_applied'],0)
        self.h.receipts.pop()
        self.apps[-1].update(arrival=None,applied=24,use_low=None)
        result = self.check()
        self.assertEqual((result['late'],result['first_use_late'],result['missing_receipt']),(1,1,1))

    def test_margin_replayed_end_to_end(self):
        h = prior.Review()
        h.setUp()
        self.addCleanup(h.doCleanups)
        self.h = h
        intake = sample(10)+sample(20)
        for entry in intake[::2]:
            entry['assignments'][0]['expires'] = entry['at']+11
        h.stream = b''.join(map(dump,intake))
        h.collect(u=1)
        self.apps = [dict(x, applied=x['at']+4, use_low=x['at']+7, use_high=x['at']+8)
                     for x in h.receipts]
        def q():
            return r.audit(self.files(),1)['phases']['q1']
        self.assertEqual(q()['timely_applied'],1)
        self.apps[-1]['use_low']=26
        self.assertEqual((q()['timely_applied'],q()['first_use_uncertain']),(0,1))
        self.apps[-1]['applied']=30
        self.assertEqual(q()['first_use_late'],1)

    def test_half_open_bounds_and_unrecorded_lateness(self):
        self.apps[-1].update(applied=None,use_low=None,use_high=21)
        out = self.check()
        self.assertEqual((out['late_without_applied'],out['first_use_late']),(1,1))
        self.apps[-1].update(applied=22,use_low=23,use_high=None)
        out = self.check()
        self.assertEqual((out['missing_use_high'],out['phases']['q1']['timely_applied']),(1,1))
        self.apps[-1].update(use_low=None,use_high=None)
        out = self.check()
        self.assertEqual((out['first_use_uncertain'],out['phases']['q1']['timely_applied']),(1,0))

    def test_mask_exclusions_survive_late_and_unobserved(self):
        self.h.interval['phase']=2
        for applied in (24,None):
            self.apps[-1]['applied']=applied
            self.assertEqual(self.check()['phases']['q2']['excluded'],1)

    def test_missing_end_or_changed_assignment(self):
        self.h.registry[-1]['finish']=None
        self.assertEqual(self.check()['phases']['q1']['timely_applied'],0)
        self.h.registry[-1]['valid_until']=22
        self.assertEqual(self.check()['phases']['q1']['late'],1)
        self.h.registry[-1]['valid_until']=29
        self.h.interval['end']=22
        self.assertEqual(self.check()['phases']['q1']['late'],1)

    def test_reject_rebinding_duplicates_and_acausal_rows(self):
        for patch in (dict(request='r10'),dict(session='else'),dict(task='z'),dict(version=2),
                      dict(at=22),dict(mask=1),dict(bound=1),dict(arrival=22),dict(arrival=None),
                      dict(applied=20),dict(use_low=25),dict(use_high=True),dict(extra=1)):
            with self.subTest(patch=patch),self.assertRaises(ValueError):
                self.check(applications=dump(dict(self.apps[-1],**patch)))
        with self.assertRaises(ValueError):
            self.check(applications=dump(self.apps[0])*2)
        with self.assertRaises(ValueError):
            self.check(applications=dump(self.apps[0]).replace(b'"use_low":',b'"use_low":1,"use_low":'))

    def test_cli_seals_inputs_and_sanitizes_errors(self):
        h = self.h
        sources = self.files()
        job = dump(dict({k:digest(v) for k,v in sources.items()},profile=r.base.PIN,uncertainty_ns=0))
        (h.root/'job').write_bytes(job)
        for k,v in sources.items():
            (h.root/k).write_bytes(v)

        def run():
            return subprocess.run([sys.executable,'-E','-B',str(Path(r.__file__).resolve()),
                                   'job',digest(job),*r.FILES],
                                  cwd=h.root,capture_output=True,timeout=30)
        success = run()
        self.assertEqual(success.returncode,0,success.stderr)
        self.assertEqual(json.loads(success.stdout),self.check())
        (h.root/'applications').write_bytes(b'private')
        failure = run()
        self.assertEqual((failure.returncode,failure.stdout,failure.stderr.strip()),
                         (2,b'',b'Invalid or incomplete observation.'))


if __name__ == '__main__':
    unittest.main()
