"""Synthetic records only. Use -E for the pinned, portable Python engine."""
from io import BytesIO
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import review186 as r
from test_review177 import sample as earlier, dump, parse, read, rows, digest, update


def observe(plan,data):
    out = BytesIO()
    result,_ = r.produce(BytesIO(data['stream']),out,parse(plan)['uncertainty_ns'],digest(plan))
    data.update(masks=out.getvalue(),completion=dump(result),receipts=b'',applications=b'')


def sample():
    raw,d = earlier(clock='replay')
    plan = dump(dict(parse(raw),profile=r.PIN))
    tape = read(d['stream'])
    i = 6
    proof = dict(tape[i]['calls'][0],after='key',received=tape[i]['at']+3)
    for k in ('calls','assignments'):
        del tape[i][k][0]['resource']
    tape[i+1]['resources'] = [proof]
    d['stream'] = rows(tape)
    observe(plan,d)
    return plan,d


class Recovery(unittest.TestCase):
    def test_only_future_requests_change(self):
        plan,d = sample()
        first = read(d['masks'])
        x = r.audit(plan,d)
        self.assertEqual(x['operation_checks']['verified'],5)
        self.assertEqual(x['operation_checks']['resource_records'],1)
        self.assertIsNone(x['numeric_thresholds_met'])
        self.assertIsNone(x['corporate_validation'])
        self.assertTrue(all(v['timely_applied'] is None for v in x['phases'].values()))
        update(d,'stream',7,resources=[])
        observe(plan,d)
        second = read(d['masks'])
        self.assertEqual(first[:-1],second[:-1])
        self.assertEqual((first[-1]['mask'],second[-1]['mask']),(2,63))

    def test_emitted_before_receipt(self):
        plan,d = sample()
        sink = BytesIO()
        def feed():
            for i,line in enumerate(d['stream'].splitlines(keepends=True)):
                if i%2:
                    self.assertEqual(len(read(sink.getvalue())),(i+1)//2)
                yield line
        seal,_ = r.produce(feed(),sink,1,digest(plan))
        self.assertEqual(dump(seal),d['completion'])

    def test_foreign_malformed_and_future_resources(self):
        plan,d = sample()
        t = read(d['stream'])
        receipt, = t[7]['resources']
        for field,bad in [('request','r500'),('task','r'),('version',True),('version',2),
                          ('session','other'),('before','other'),('after','other'),
                          ('method','POST'),('service',2),('resource',True),('phase',0),
                          ('received',402),('received',406),('received',False)]:
            with self.subTest(field=field,bad=bad), self.assertRaises(ValueError):
                update(d,'stream',7,resources=[dict(receipt,**{field:bad})])
                observe(plan,d)
        for key,value in ((6,[receipt]),(7,[receipt,receipt]),(7,{}),(9,[receipt])):
            d['stream'] = rows(t)
            update(d,'stream',key,resources=value)
            with self.assertRaises(ValueError):
                observe(plan,d)

    def test_scope_retired_on_missing_assignment(self):
        plan,d = sample()
        update(d,'stream',6,assignments=[])
        observe(plan,d)
        answers = read(d['masks'])
        self.assertEqual([(x['mask'],x['bound']) for x in answers[-2:]],[(63,False)]*2)

    def test_expiry_including_uncertainty(self):
        plan,d = sample()
        for exp,bound in ((405,False),(407,False),(408,True)):
            tape = read(d['stream'])
            tape[6]['assignments'][0]['expires'] = exp
            d['stream'] = rows(tape)
            observe(plan,d)
            self.assertEqual(read(d['masks'])[-1]['bound'],bound)
            self.assertTrue(read(d['masks'])[-2]['bound'])

    def test_contradiction_retires_scope(self):
        plan,d = sample()
        t = read(d['stream'])
        t[6]['calls'][0]['repeated'] = True
        d['stream'] = rows(t)
        observe(plan,d)
        self.assertFalse(read(d['masks'])[-1]['bound'])
        with self.assertRaises(ValueError):
            r.audit(plan,d)

    def test_preceding_confirmation_enters_repeat_window(self):
        plan,d = sample()
        t = read(d['stream'])
        for k in ('calls','assignments'):
            x = t[8][k][0]
            x['service'] = 1
            del x['resource']
        t[8]['calls'][0]['repeated'] = True
        d['stream'] = rows(t)
        update(d,'operations',4,service=1)
        observe(plan,d)
        self.assertEqual(r.audit(plan,d)['operation_checks']['verified'],5)
        update(d,'stream',7,resources=[])
        observe(plan,d)
        self.assertEqual(r.audit(plan,d)['operation_checks']['conflict'],1)

    def test_independent_ledger_detects_untrue_resource(self):
        plan,d = sample()
        update(d,'operations',3,resource=99)
        with self.assertRaises(ValueError):
            r.audit(plan,d)
        update(d,'operations',3,resource=0)
        old = d['masks']
        update(d,'intervals',1,phase=5)
        self.assertEqual(r.audit(plan,d)['phases']['q5']['excluded'],1)
        self.assertEqual(old,d['masks'])

    def test_stale_transcript_rejected(self):
        plan,d = sample()
        update(d,'stream',7,resources=[])
        with self.assertRaises(ValueError):
            r.audit(plan,d)

    def test_old_profile_rejected(self):
        plan,d = sample()
        with self.assertRaises(ValueError):
            r.audit(dump(dict(parse(plan),profile=r.prior.PIN)),d)

    def test_mixed_versions_and_unrelated_task(self):
        plan,d = sample()
        t = read(d['stream'])
        t[6]['assignments'][0]['version'] = 2
        t[8]['calls'].append(dict(t[8]['calls'][0],task='else',request='other'))
        t[8]['assignments'].append(dict(t[8]['assignments'][0],task='else',request='other'))
        t[9]['links'].append(dict(request='other',after='key'))
        d['stream'] = rows(t)
        observe(plan,d)
        self.assertEqual([x['bound'] for x in read(d['masks'])[-3:]],[False,False,True])

    def test_separate_delivery_and_review_processes(self):
        plan,d = sample()
        cmd = [sys.executable,'-E','-B',str(r.HERE/'review186.py')]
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
