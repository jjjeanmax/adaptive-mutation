"""Verify the comparison at a common service event using original per-operation order."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
from . import eve_ownership_score as audit, eve_use_boundary as trial, run
from .eve_serial import BUDGET
from ..evaluate import require, pinned

ROOT = Path(__file__).with_name('eve_use_boundary_measured')
HASHES = {
    "calls.jsonl": "481ba0f253d99605d05f4e18892ad11cb05821162555f2c36ec7694a755efb89",
    "clock.json": "9a30be503e651d8c7b9d1945d361d1deb6db7de09d0f33f2898c196908bface1",
    "journal.jsonl": "d5d236108a144996e604bcfdfbf6a842d2b19972f85622612931350306afc882",
    "repeat.jsonl": "e8505d154e1c619ecb9bdd663c74d18843ad9c6983f8c22437d10044fc7e5efe",
    "ticks.jsonl": "0aea8480775fc2bdd0c7b9a93208a069a43b8b93fa3c2b2e4f01a220d1723f31"
}


def load(root=ROOT):
    data = {n:pinned(root/n,pin) for n,pin in HASHES.items()}
    return [run.parse(data[n]) if n.endswith('.json') else [run.parse(x) for x in data[n].splitlines()]
            for n in HASHES]


def score(calls,clock,journal,repeats,ticks):
    totals = audit.serial_journal.verify(calls,journal,boundary=True)
    plan = list(trial.schedule())
    require(totals['sessions']==len(plan) and len(ticks)==len(plan)*4==len(repeats),'incomplete boundary series')
    audit.reproduce(calls,clock,ticks,plan,recovery=trial,repeats=repeats)
    tasks = defaultdict(list)
    for record,msg in zip(journal,calls,strict=True):
        if record['op']!='close':
            tasks[record['session'],record['task'],record['version']].append((record,msg))
    counts = defaultdict(Counter)
    delays,after_snapshot = [],[]
    for old,new in zip(ticks,repeats,strict=True):
        mode,_,lane,_ = plan[old['index']]
        events = tasks.pop((old['row']['binding'][1],old['row']['task_id'],old['version']))
        start,begin = events[0]
        (initial,first),(snapshot,second) = [p for p in events if p[0]['op']=='inspect']
        (use,request), = [p for p in events if p[0]['op']=='use']
        reads = [r for r,_ in events if r['op']=='read']
        require(len(reads)==3 and start['operation']==old['token'] and initial['seq']<reads[0]['seq']
                and first['arrived_ns']<=old['returned_ns']<=second['sent_ns']<=second['arrived_ns']<=
                new['started_ns']<=new['result']['checked_ns']<=new['issued_ns']<=request['sent_ns']<=
                request['arrived_ns']<=new['returned_ns'],'order or ownership error')
        done = reads[-1]['seq']<use['seq']
        require(done==(old['lane']==(lane+old['version']-1)%2) and
                (reads[-1]['seq']<snapshot['seq'])==(done and mode=='before'),
                'wrong completion pattern')
        require(use['admitted']==new['admitted'] and use['digest']==old['receipt']['decision_sha256']
                and new['result']['decision_sha256']==use['digest'],'wrong boundary receipt')
        outcome = 'ended' if done else 'running'
        delta = new['returned_ns']-begin['sent_ns']
        after_snapshot.append(new['returned_ns']-second['arrived_ns'])
        delays.append(delta)
        for group in ('all',mode):
            counts[group][outcome] += 1
            counts[group]['late'] += int(delta>BUDGET)
            counts[group]['missing_initial'] += int(old['results']['direct']['status']!='current')
            counts[group]['initial_'+outcome] += int(old['results']['direct']['status']=='current')
            counts[group]['repeat_'+outcome] += int(new['result']['status']=='current')
            counts[group]['boundary_'+outcome] += int(use['admitted'])
    require(not tasks,'unscored operation')
    return dict(plan=trial.PLAN,collector='560b33514877a750cbf0afe2dc47c7857fc44e29',pins=HASHES,
                workload=totals,delivery_ns=audit.summary(delays),after_snapshot_ns=audit.summary(after_snapshot),
                counts=counts,budget_ns=BUDGET,
                scope='task status at serialized passive use, no independent phase labels or intervention')


if __name__=='__main__':
    report = score(*load())
    if sys.argv[1:]==['--verify']:
        require(audit.equal(report,run.parse((ROOT/'summary.json').read_bytes())),'boundary comparison changed')
        print('service boundary admission reproduced')
    else:
        print(json.dumps(report,indent=2,sort_keys=True))
