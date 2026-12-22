"""Local synthetic tests of the four guest processes. No network or guest credentials."""
from contextlib import ExitStack
from hashlib import sha256
from itertools import permutations, product
import json
from pathlib import Path
from random import Random
from shutil import copyfile
from subprocess import PIPE, Popen
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from .change_trial import eve_revision_peer as guest


class RevisionGuestTests(unittest.TestCase):
    def test_assignment_and_every_grant_schedule(self):
        tasks = list(guest.assignment(Random(1)))
        self.assertEqual(len(tasks),1944)
        combinations = set(product(('q0','q3','q5'),repeat=4))
        for block in range(6):
            batch = tasks[block*324:(block+1)*324]
            grouped = {tuple(t['phase'] for t in batch[i:i+4]) for i in range(0,324,4)}
            self.assertEqual(grouped,combinations)
            for i,task in enumerate(batch):
                self.assertEqual((task['index'],task['slot']),(block*81+i//4,i%4))
                if block in (1,2) and task['phase']=='q0':
                    self.assertIn(task['lag'],('key','value'))
                else:
                    self.assertIsNone(task['lag'])
            for a,b,c in permutations(range(3)):
                grants = (a,a,a) if block==3 else (a,b,c)
                for phase in ('q0','q3','q5'):
                    for lag in (('key','value') if block in (1,2) and phase=='q0' else (None,)):
                        job = dict(index=block*81,phase=phase,lag=lag)
                        track = [guest.selection(job,grants[:n]) for n in (1,2,3)]
                        expected = list(zip(grants,grants))
                        if lag:
                            slow = (a,a,b) if block==1 else (a,a,a)
                            expected = list(zip(slow,grants) if lag=='key' else zip(grants,slow))
                        elif phase!='q0' and block!=4:
                            fixed = (a,b,a) if block==5 else (a,a,a)
                            expected = list(zip(fixed,grants) if phase=='q3' else zip(grants,fixed))
                        self.assertEqual(track,expected)

    def test_four_process_cycle_and_readback(self):
        # Shorten only the expected number of operations. The isolated guest
        # entry point, hidden assignment, IPC and SQLite files are unchanged.
        launcher = ('import sys,runpy;sys.path.insert(0,".");import eve_dependency_peer as base;'
                    'base.N=8;runpy.run_path("eve_revision_peer.py",run_name="__main__")')
        with TemporaryDirectory() as tmp, ExitStack() as stack:
            path = Path(tmp)
            for module in (guest.base,guest):
                copyfile(module.__file__,path/Path(module.__file__).name)
            def start(role):
                proc = stack.enter_context(Popen([sys.executable,'-I','-B','-u','-c',launcher,role],
                                                  stdin=PIPE,stdout=PIPE,stderr=PIPE,cwd=tmp))
                stack.callback(proc.kill)
                return proc
            worker = start('worker')
            pin = json.loads(worker.stdout.readline())
            self.assertEqual(pin,dict(truth_sha256=sha256((path/'truth.jsonl').read_bytes()).hexdigest()))
            peers = dict(worker=worker,source=start('source'),audit=start('audit'),sink=start('sink'))
            replies = {role:[] for role in peers}
            def call(role,coord,**fields):
                proc = peers[role]
                req = dict(coord,nonce=uuid4().hex,**fields)
                proc.stdin.write(guest.base.encode(req))
                proc.stdin.flush()
                row = json.loads(proc.stdout.readline())
                for key in req:
                    self.assertEqual(row[key],req[key])
                self.assertEqual(row['seq'],len(replies[role])+1)
                self.assertGreater(row['local_ns'],0)
                replies[role].append(row)
                return row
            final = []
            for index in range(2):
                session = uuid4().hex
                tasks = [uuid4().hex,uuid4().hex]
                for slot in range(4):
                    coord = dict(index=index,slot=slot,session=session,task=tasks[slot%2],
                                 operation=uuid4().hex,version=slot//2+1)
                    grants = []
                    for part in (1,2,3):
                        coord['part'] = part
                        source = call('source',coord)
                        grants.append(source['grant'])
                        self.assertEqual(source['rows'],[[11,21],[12,22],[13,23]])
                        used = call('worker',coord,rows=source['rows'],grant=source['grant'])
                        audit = call('audit',coord)
                        for k in ('key','value','hit','stored'):
                            self.assertEqual(used[k],audit[k])
                        self.assertEqual(audit['hit'],7*audit['key'])
                        self.assertEqual(audit['stored'],audit['value'])
                        self.assertTrue({'lag','phase'}.isdisjoint(used))
                    self.assertEqual(sorted(grants),[0,1,2])
                    for policy in ('open','current','history','cautious'):
                        allow = policy in ('open','history')
                        data = dict(policy=policy,hit=audit['hit'] if allow else None,
                                    stored=audit['stored'] if allow else None)
                        call('sink',coord,**data)
                        final.append(dict(coord,**data))
            for role,proc in peers.items():
                proc.stdin.close()
                self.assertEqual(proc.wait(timeout=10),0,proc.stderr.read())
                self.assertEqual(proc.stdout.read(),b'')
                self.assertEqual([json.loads(r) for r in (path/(role+'.jsonl')).read_bytes().splitlines()],
                                 replies[role])
            self.assertEqual([json.loads(r) for r in (path/'sink_final.jsonl').read_bytes().splitlines()],final)
            truth = (path/'truth.jsonl').read_bytes()
            self.assertEqual(sha256(truth).hexdigest(),pin['truth_sha256'])
            for n,raw in enumerate(truth.splitlines()[:8]):
                phase = json.loads(raw)['phase']
                operation = replies['worker'][3*n:3*n+3]
                first = operation[0]['grant']
                for row in operation:
                    self.assertEqual(row['key'],11+(first if phase=='q3' else row['grant']))
                    self.assertEqual(row['value'],21+(first if phase=='q5' else row['grant']))
