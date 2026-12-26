"""Invented holder records only. Run with python -E -B -m unittest test_review177."""
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import review177 as r
from test_review170 import digest, dump, example, rows, update

parse = r.original._parse
read = r.original._rows


def sample(view='full',**opts):
    raw,data = example(**opts)
    plan = dump(dict(parse(raw),profile=r.PIN))
    tape = read(data['stream'])
    ledger = []
    for group in tape[::2]:
        for entry in group['calls']:
            ledger.append({k:v for k,v in dict(entry,at=group['at']).items() if k!='before'})
    data['operations'] = rows(ledger)
    if view!='full':
        for entry in tape[-2]['calls']+tape[-2]['assignments']+tape[-1]['confirmations']:
            del entry['resource']
            if view=='missing':
                del entry['service'],entry['method']
        if view=='repeat':
            tape[-2]['calls'][0]['repeated'] = False
    data['stream'] = rows(tape)
    observe(plan,data)
    return plan,data


def observe(plan,data):
    out = BytesIO()
    result,_ = r.produce(BytesIO(data['stream']),out,parse(plan)['uncertainty_ns'],digest(plan))
    data['masks'] = out.getvalue()
    data['completion'] = dump(result)
    receipts = [dict(x,arrival=x['at']+4) for x in read(data['masks'])]
    data['receipts'] = rows(receipts)
    data['applications'] = rows(dict(x,applied=x['at']+8,use_low=x['at']+12,use_high=x['at']+13)
                                for x in receipts)


class Holder(unittest.TestCase):
    def test_reference_never_enters_estimator(self):
        plan,d = sample()
        x = r.audit(plan,d)
        self.assertEqual(x['pairs']['all']['timely'],1)
        self.assertEqual(x['visibility']['full']['n'],5)
        self.assertEqual(x['visibility']['full']['timely_applied'],x['pairs']['all']['timely']+1)
        self.assertEqual(x['episodes']['phases']['q5']['no_requests'],1)
        self.assertEqual(x['case_results'][0]['timely'],1)
        self.assertNotIn(b'secret_case',r.pack(x))
        self.assertIsNone(x['corporate_validation'])
        sealed = d['masks']
        update(d,'intervals',1,phase=5)
        y = r.audit(plan,d)
        self.assertEqual(y['cases_with_exclusions'],1)
        self.assertEqual(d['masks'],sealed)

    def test_audit_same_operation_after_redaction(self):
        for v in ('missing','fields','repeat'):
            with self.subTest(view=v):
                plan,d = sample(v)
                x = r.audit(plan,d)
                self.assertEqual(x['visibility'][v]['n'],1)
                self.assertEqual(x['operation_checks']['verified'],5)
                self.assertEqual(x['pairs']['all']['operation'],0)
                self.assertEqual(x['pairs']['all']['ambiguous']+x['pairs']['all']['timely'],1)
                self.assertEqual(read(d['masks'])[-1]['bound'],True)
                if v=='missing':
                    self.assertEqual(x['visibility'][v]['ambiguous'],1)
                d['operations'] = rows(read(d['operations'])[:-1])
                y = r.audit(plan,d)
                self.assertEqual(y['operation_checks']['no_record'],1)
                self.assertEqual(y['pairs']['all']['operation'],1)
                self.assertEqual(y['cases_all_right'],0)
                self.assertEqual(x['phases'],y['phases'])

    def test_disagreeing_object_or_method_blocks_pair(self):
        for view,field,val in [('full','resource',8),('fields','service',9),
                               ('repeat','method','POST'),('missing','resource',2)]:
            plan,d = sample(view)
            update(d,'operations',4,**{field:val})
            x = r.audit(plan,d)
            self.assertEqual(x['operation_checks']['conflict'],int(view!='missing'))
            self.assertEqual(x['pairs']['all']['operation'],1)
            self.assertEqual(x['case_results'][0]['both_right'],0)

    def test_invalid_operation_identity_or_extra_record(self):
        for kw in (dict(task='other'),dict(version=True),dict(at=499),dict(resource=False),
                   dict(phase=0),dict(service=-1)):
            plan,d = sample('repeat')
            update(d,'operations',4,**kw)
            with self.assertRaises(ValueError):
                r.audit(plan,d)
        plan,d = sample()
        d['operations'] *= 2
        with self.assertRaises(ValueError):
            r.audit(plan,d)

    def test_runtime_bit_never_in_proof_and_no_label_in_input(self):
        for v,side,kw in [('repeat','assignments',dict(repeated=False)),
                          ('fields','calls',dict(repeated=1)),('repeat','calls',dict(repeated=None)),
                          ('full','calls',dict(repeated=False)),('missing','calls',dict(repeated=True)),
                          ('fields','calls',dict(phase=1)),('fields','calls',dict(service=True))]:
            plan,d = sample(v)
            tape = read(d['stream'])
            tape[-2][side][0].update(kw)
            d['stream'] = rows(tape)
            with self.assertRaises(ValueError):
                observe(plan,d)

    def test_late_proof_and_version_mismatch(self):
        for late in (True,False):
            plan,d = sample('repeat',late=late)
            if not late:
                tape = read(d['stream'])
                tape[-2]['assignments'][0]['version'] += 1
                d['stream'] = rows(tape)
                observe(plan,d)
            x = r.audit(plan,d)
            self.assertEqual(x['visibility']['repeat']['unverified'],1)
            self.assertEqual(x['pairs']['all']['unverified' if late else 'operation'],1)
            self.assertEqual(x['operation_checks']['uncheckable'],int(not late))
            self.assertEqual(read(d['masks'])[-1]['mask'],63)

    def test_no_timing_claim_in_replay_or_on_boundary(self):
        x = r.audit(*sample('fields',clock='replay'))
        self.assertIsNone(x['visibility']['fields']['timely_applied'])
        self.assertIsNone(x['case_results'][0]['timely'])
        self.assertIsNone(x['numeric_thresholds_met'])
        plan,d = sample()
        update(d,'receipts',4,arrival=502)
        update(d,'applications',4,arrival=502)
        self.assertEqual(r.audit(plan,d)['pairs']['all']['timing_unknown'],1)

    def test_commitments_before_matching(self):
        plan,d = sample('repeat')
        with patch.object(r,'_views',side_effect=AssertionError):
            for raw,bad in ((plan+b' ',d),(plan,dict(d,masks=d['masks']+b' ')),
                            (dump(dict(parse(plan),profile=r.old.PIN)),d)):
                with self.assertRaises(ValueError):
                    r.audit(raw,bad)

    def test_registered_operation_without_observation(self):
        plan,d = sample()
        d['stream'] = rows(read(d['stream'])[:-2])
        observe(plan,d)
        x = r.audit(plan,d)
        self.assertEqual(x['visibility']['unobserved']['unverified'],1)
        self.assertEqual(x['operation_checks']['no_input'],1)
        self.assertEqual(x['pairs']['all']['unverified'],1)

    def test_inconsistent_repeat_is_only_audited_after_predictions(self):
        plan,d = sample('repeat')
        tape = read(d['stream'])
        tape[-2]['calls'][0]['repeated'] = True
        d['stream'] = rows(tape)
        observe(plan,d)
        x = r.audit(plan,d)
        self.assertEqual(x['operation_checks']['conflict'],1)
        self.assertEqual(x['pairs']['all']['operation'],1)
        self.assertEqual(x['visibility']['repeat']['ambiguous'],1)
        self.assertEqual(x['cases_all_right'],0)

    def test_simultaneous_distinct_tasks_are_isolated(self):
        plan,d = sample('repeat')
        tape = read(d['stream'])
        call = dict(tape[-2]['calls'][0],request='other',task='r')
        proof = dict(tape[-2]['assignments'][0],request='other',task='r')
        tape[-2]['calls'].append(call)
        tape[-2]['assignments'].append(proof)
        tape[-1]['links'].append(dict(request='other',after='key'))
        d['stream'] = rows(tape)
        d['registry'] += dump(dict(read(d['registry'])[-1],request='other',task='r'))
        d['operations'] += dump(dict(read(d['operations'])[-1],request='other',task='r'))
        observe(plan,d)
        # r has seen this service and object, i has not.
        x = r.audit(plan,d)
        self.assertEqual(x['operation_checks']['conflict'],1)
        self.assertEqual(x['pairs']['all']['timely'],1)
        self.assertEqual(x['visibility']['repeat']['n'],2)
        tape[-2]['calls'][-1]['repeated'] = True
        d['stream'] = rows(tape)
        observe(plan,d)
        self.assertEqual(r.audit(plan,d)['operation_checks']['verified'],6)

    def test_separate_delivery_and_review_processes(self):
        plan,d = sample('repeat',clock='replay')
        cmd = [sys.executable,'-E','-B',str(r.HERE/'review177.py')]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            seal = root/'completion'
            out = subprocess.run(cmd+['--observe','1',digest(plan),seal],input=d['stream'],
                                 capture_output=True,check=True)
            self.assertEqual(out.stdout,d['masks'])
            self.assertEqual(seal.read_bytes(),d['completion'])
            job = dump(dict({k:digest(d[k]) for k in r.FILES},uncertainty_ns=1,profile=r.PIN))
            for k,v in dict(d,plan=plan,job=job).items():
                if k!='completion':
                    (root/k).write_bytes(v)
            args = [root/'plan',digest(plan),root/'job',digest(job),*(root/k for k in r.FILES)]
            result = subprocess.run(cmd+args,capture_output=True,check=True)
            self.assertEqual(parse(result.stdout),r.audit(plan,d))

    def test_pinned_job_includes_ledger(self):
        plan,d = sample('fields')
        job = dump(dict({k:digest(d[k]) for k in r.FILES},uncertainty_ns=1,profile=r.PIN))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for k,v in dict(d,plan=plan,job=job).items():
                (root/k).write_bytes(v)
            args = [root/'plan',digest(plan),root/'job',digest(job),*(root/k for k in r.FILES)]
            self.assertEqual(r.review(*args),r.audit(plan,d))
            (root/'operations').write_bytes(b'')
            with self.assertRaises(ValueError):
                r.review(*args)
