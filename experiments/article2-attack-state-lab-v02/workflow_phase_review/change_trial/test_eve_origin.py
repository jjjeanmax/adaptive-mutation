"""Dry run only. Invented orders on the pinned STORE stream are not a measured trial."""
from collections import Counter
from pathlib import Path
from unittest import TestCase
from uuid import uuid4

from . import eve_origin as trial, eve_origin_orders as ledger, run
from .eve_store_score import ROOT, INDEX
from ..evaluate import pinned
from ..relation import PHASES


class OriginTests(TestCase):
    def test_orders_all_slots(self):
        from tempfile import TemporaryDirectory
        import sys
        import subprocess
        source = Path(ledger.__file__).resolve()
        with TemporaryDirectory() as d:
            proc = subprocess.Popen([sys.executable,'-I','-B','-u',str(source)],stdin=subprocess.PIPE,
                                    stdout=subprocess.PIPE,cwd=d)
            with proc:
                pin = run.parse(proc.stdout.readline())['orders_sha256']
                actual = []
                for i in range(256):
                    session = uuid4().hex
                    tasks = [uuid4().hex for _ in range(2)]
                    choices = []
                    for j in range(4):
                        key = dict(session=session,task=tasks[j%2],index=i,slot=j,version=1+j//2)
                        for op in ('issue','confirm'):
                            fields = {} if op=='issue' else dict(root=a['root'],job=a['job'],process=uuid4().hex)
                            req = dict(key,nonce=uuid4().hex,op=op,**fields)
                            proc.stdin.write(run.encode(req))
                            proc.stdin.flush()
                            r = run.parse(proc.stdout.readline())
                            self.assertTrue(trial.echo(req,r))
                            if op=='issue':
                                a = r
                            else:
                                self.assertNotEqual(a['ticket'] is None,r['case_ref'] is None)
                                choices.append('local' if a['ticket'] else 'review')
                    actual.append(dict(index=i,route=choices))
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=10),0)
            raw = (Path(d)/'orders.jsonl').read_bytes()
            self.assertEqual(pin,run.digest(raw))
            self.assertEqual(actual,list(map(run.parse,raw.splitlines())))
            self.assertEqual(list(Counter(tuple(r['route']) for r in actual).values()),[16]*16)

    def test_join_controls_and_timing(self):
        pins = run.parse(pinned(ROOT/'index.json',INDEX))
        public = run.parse(pinned(ROOT/'public.json',pins['public.json']))
        # Reuse only observable exchanges. Manufacture no timing or incidence claim.
        calls = iter(map(run.parse,pinned(ROOT/'calls.jsonl',pins['calls.jsonl']).splitlines()))
        ticks = iter(t for r in map(run.parse,pinned(ROOT/'predictions.jsonl',pins['predictions.jsonl']).splitlines())
                     for t in (r['tick_ns'],r['issued_ns'],r['received_ns']))
        starts = {}
        stamp = 0

        def call(peer,req):
            nonlocal stamp
            if peer in ('reader','consumer','audit'):
                v = next(calls)
                self.assertEqual((v['peer'],v['request']),(peer,dict(req,nonce=v['request']['nonce'])))
                stamp = v['arrived_ns']
                return v
            answer = dict(req,nonce=uuid4().hex)
            if peer=='ledger':
                if req['op']=='issue':
                    answer.update(root=uuid4().hex,job=uuid4().hex,ticket=None if req['slot']%2 else 'ticket')
                else:
                    answer.update(case_ref='case' if req['slot']%2 else None)
            elif peer=='worker':
                if req['op']=='launch':
                    answer.update(process=uuid4().hex)
                    starts[req['task']] = {k:answer[k] for k in ('process','job','root')}
                else:
                    answer.update(starts[req['task']],sha256=run.digest(bytes.fromhex(req['data'])))
            else:
                answer.update(sha256=run.digest(bytes.fromhex(req['payload'])))
            stamp += 1
            return dict(sent_ns=stamp,arrived_ns=stamp,reply=answer)

        class Enough(Exception):
            pass

        rows = []

        def save(row):
            rows.append(row)
            if len(rows)==32:
                raise Enough

        with self.assertRaises(Enough):
            trial.perform(public['jobs'],public['domain'],call,lambda:next(ticks),save)
        for row in rows:
            a = row['results']
            key = a['no_roots']['phases']
            self.assertEqual(len(key),2)
            expected = [key[row['slot']%2]]
            self.assertEqual(a['joined']['phases'],expected)
            self.assertEqual(a['joined']['blockers'],[])
            self.assertEqual(a['context']['phases'],list(PHASES[1:]) if row['slot']%2 else ['q0'])
            self.assertEqual(a['conflict']['phases'],key)
            self.assertEqual(a['crossed']['phases'],key)
            self.assertEqual(a['late']['phases'],list(PHASES) if row['part']==1 else expected)
            self.assertEqual(a['inverted']['phases'],[key[1-row['slot']%2]])
