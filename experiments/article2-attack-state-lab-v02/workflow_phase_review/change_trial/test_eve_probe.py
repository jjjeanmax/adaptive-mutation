"""Check the registered service boundary, including the effect of completion after a reply."""
from collections import Counter
from copy import deepcopy
from pathlib import Path
import subprocess
import sys
import tempfile
from time import perf_counter_ns
from unittest import TestCase

from . import eve_probe as p, probe_journal


class ProbeTests(TestCase):
    def test_schedule(self):
        plan = list(p.schedule())
        self.assertEqual(len(plan),120)
        counts = Counter(plan)
        self.assertEqual(set(counts.values()),{5})
        self.assertEqual(len(counts),24)

    def test_reject_unbound_snapshot(self):
        key = ('actor','s','e','pages','clock','task')
        ref = p.Readback(key,'id',1,'directory')
        req = dict(nonce='n',session='s',task='task',op='probe')
        row = dict(request=req,sent_ns=11,arrived_ns=14,reply=dict(req,resource='directory',operation='id',
                                                                  version=1,parts=1,seq=3,local_ns=4))
        def evaluate(answer):
            return ref.census('probe','n',answer,after_ns=10,before_ns=15,source='service')
        self.assertEqual(evaluate(row)[0],'running')
        for field,value in [('nonce','p'),('session','t'),('task','other'),('version',True),
                            ('operation','z'),('parts',False),('parts',4),('resource','file'),('op','inspect')]:
            bad = dict(row,reply=dict(row['reply'],**{field:value}))
            self.assertIsNone(evaluate(bad)[1])
        for bad in (None, {}, dict(row,sent_ns=9),dict(row,arrived_ns=15),dict(row,request=dict(req,task='t'))):
            self.assertIsNone(evaluate(bad)[1])
        empty = dict(row,reply=dict(row['reply'],parts=3))
        self.assertEqual(evaluate(empty)[1]['body']['items'], [])

    def paired(self,sample,audit=probe_journal,retry=None):
        results = {n:[] for n in ('calls','grants','ticks','use')}
        with tempfile.TemporaryDirectory() as work:
            def launch(script):
                home = Path(work)/script
                home.mkdir()
                cmd = [sys.executable,'-I','-B','-u',str(Path(__file__).resolve().with_name(script))]
                return subprocess.Popen(cmd,cwd=home,stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            def original(script):
                raw = (Path(work)/script/'journal.jsonl').read_bytes()
                return [p.run.parse(x) for x in raw.splitlines()]
            reader,ledger = 'eve_serial_peer.py','eve_revocation_peer.py'
            with launch(reader) as first, launch(ledger) as second:
                def call(key,op,**extra):
                    authority = op in ('issue','lookup','review','confirm')
                    peer = second if authority else first
                    req = dict(op=op,session=key[1],task=key[5],nonce=p.uuid4().hex,**extra)
                    sent = perf_counter_ns()
                    peer.stdin.write(p.run.encode(req))
                    peer.stdin.flush()
                    reply = p.run.parse(peer.stdout.readline())
                    row = dict(request=req,reply=reply,sent_ns=sent,arrived_ns=perf_counter_ns())
                    results['grants' if authority else 'calls'].append(row)
                    return row
                p.perform('clock',call,perf_counter_ns,lambda k,r:results[k].append(r),
                          schedule_override=sample,retry=retry)
            self.assertEqual((first.returncode,second.returncode),(0,0))
            stages = [(stage,j) for stage,_,_ in sample for j in (0,1)]
            totals = audit.verify(results['calls'],original(reader),results['grants'],original(ledger),
                                           stages=stages)
            self.assertEqual(totals['operations'],48)
        return results

    def test_service_lifecycle_and_admission(self):
        sample = [(stage,mode,0) for stage in p.STAGES for mode in p.MODES]
        results = self.paired(sample)
        accepted = 0
        for n,tick in enumerate(results['ticks']):
            if tick['step'] == 0:
                continue
            stage,mode,_ = sample[tick['index']]
            early = tick['lane'] == tick['version']-1
            r = tick['decisions']['probe']
            u = results['use'][n//4*2+tick['lane']]
            self.assertFalse(u['result']['automatic_defender_action_authorized'])
            self.assertNotEqual(tick['decisions']['strict']['phases'], ['q0'])
            allowed = 'withdrawal_notice' not in r
            at_tick = allowed and mode == 'timely' and not (early and stage == 'before')
            self.assertEqual(r['phases']==['q0'],at_tick)
            self.assertEqual(u['result']['phases']==['q0'],at_tick and not (early and stage == 'between'))
            if u['result']['phases'] == ['q0']:
                accepted += 1
                check = next(c for c in results['calls'] if c['reply']['op'] == 'inspect'
                             and c['reply']['operation'] == r['operation_binding']['operation_id'])
                body = check['reply']
                client = p.Readback(tuple(r['binding'])+(r['task_id'],),body['operation'],body['version'],body['resource'])
                def guard(answer,deadline):
                    return client.at_use(answer,tick['received_ns'],body['nonce'],check,now_ns=u['checked_ns'],
                                         deadline_ns=deadline)['phases']
                self.assertNotEqual(guard(r,u['checked_ns']-1),['q0'])
                for field,value in [('task_id','foreign'),('valid_until_ns',u['checked_ns']),
                                    ('withdrawal_notice',{}),('mandate_evidence_ids',[])]:
                    self.assertNotEqual(guard(dict(r,**{field:value}),u['checked_ns']),['q0'])
                other = deepcopy(r)
                other['operation_binding']['operation_id'] = 'another'
                self.assertNotEqual(guard(other,u['checked_ns']),['q0'])
        self.assertGreaterEqual(accepted,2)

    def test_paired_recovery(self):
        from . import eve_recheck as retry, recheck_journal
        sample = [(stage,mode,0) for stage in p.STAGES for mode in retry.MODES]
        self.assertEqual(Counter(retry.schedule()),Counter({(s,m,j):5 for s,m,_ in sample for j in (0,1)}))
        results = self.paired(sample,recheck_journal,retry)
        accepted = 0
        for u in results['use']:
            stage,mode,_ = sample[u['index']]
            result = u['renewal']
            active = stage == 'running' or u['lane'] != u['version']-1
            self.assertNotEqual(u['result']['phases'],['q0'])
            self.assertNotEqual(result['decisions']['strict']['phases'],['q0'])
            answer = result['decisions']['probe']
            allowed = 'withdrawal_notice' not in answer
            expected = active and allowed and mode == 'both'
            self.assertEqual(answer['phases']==['q0'],expected)
            if expected:
                accepted += 1
            self.assertEqual(result['sources']['work'],'missing' if mode=='no_work'
                             else 'running' if active else 'ended')
            self.assertEqual(result['sources']['right'],{'no_right':'missing','foreign_right':'mismatch'}.get(
                mode,'accepted' if allowed else 'withdrawn'))
        self.assertGreaterEqual(accepted,2)
