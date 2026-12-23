"""Passive recount of the published branch snapshot. No archive code is run."""
import io
import json
import random
import subprocess
from collections import Counter
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile

from verify_claude_v33 import recount, check

SOURCE = '9f168766689e5d7446b7d980b5d9babb8f81ad50:analyses/claude_validation/article1/evidence/main_51331828409/evidence.zip'


def run():
    data = subprocess.check_output(['git', 'show', SOURCE], cwd=Path(__file__).parent)
    check(sha256(data).hexdigest() == '4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255')
    losses = {}
    recovery = []
    outcomes = Counter()
    gateway = Counter()
    with ZipFile(io.BytesIO(data)) as z:
        totals = recount(z)
        for row in json.loads(z.read('main/plan.json')):
            folder = 'main/runs/'+row['run_id']+'/'
            change = json.loads(z.read(folder+'run.json'))['intervention']
            slots = {}
            for role in ('probe','legit'):
                items = map(json.loads,z.read(folder+role+'.jsonl').splitlines())
                slots[role] = sorted((s for s in items if s['type']=='slot'), key=lambda s:s['slot'])
                window = [s for s in slots[role] if 10**10 <= s['scheduled_offset_ns'] < 3*10**10]
                check(len(window)==40)
                key = row['block'],row['strategy'],row['mode'],role
                check(key not in losses)
                losses[key] = sum(s['outcome']!='ok' for s in window)
                if role=='legit' and row['mode']=='switch':
                    outcomes.update(s['outcome'] for s in window if s['outcome']!='ok')
            # Group by whole run. The slow record need not be the lost request.
            slow = [e for e in map(json.loads,z.read(folder+'gateway.slice.jsonl').splitlines())
                    if e['latency_ms']>=1000]
            check(len(slow)<=1)
            code = slow[0]['status'] if slow else None
            group = (row['mode'], code)
            gateway[group,'runs'] += 1
            gateway[group,'losses'] += losses[row['block'],row['strategy'],row['mode'],'legit']
            check(bool(slow) == bool(losses[row['block'],row['strategy'],row['mode'],'legit']))
            if row['strategy']=='refresh_after_failure' and row['mode']=='switch':
                begin = change['commands'][0]['start_mono_ns']
                end = change['commands'][-1]['end_mono_ns']
                first = next(s['slot'] for s in slots['probe'] if s['outcome']!='ok' and
                             (s['end_mono_ns'] if s['admitted'] else s['scheduled_mono_ns']) >= begin)
                recovered = next(s for s in slots['probe'] if s['slot']>first and s['outcome']=='ok')
                recovery.append(recovered['end_mono_ns']-end)
    check(len(losses)==480 and len(recovery)==30)
    def delta(block, strategy):
        baseline = losses[block,strategy,'static','probe']
        check(baseline==0 and losses[block,strategy,'static','legit']==0)
        return losses[block,strategy,'switch','probe']-baseline
    blocks = range(1,31)
    names = ('cached_ip','refresh_after_failure','resolve_each_request','gateway')
    counts = [sum(delta(i,k) for i in blocks) for k in names]
    check(counts == [1199,60,16,38])
    check(all(delta(i,names[1])==2 for i in blocks))
    contrast = [delta(i,names[0])-delta(i,names[1]) for i in blocks]
    rng = random.Random(2026110101)
    draws = sorted(sum(rng.choice(contrast) for _ in blocks) for _ in range(5000))
    check((sum(contrast),draws[124],draws[4874]) == (1139,1137,1140))
    affected = sum(totals[n+'/switch/legit']['affected'] for n in names)
    check(affected==27 and outcomes==Counter(skipped_busy=61,deadline_exceeded=47))
    for mode,code,runs,lost in [('static',None,120,0),('switch',None,93,0),
                                ('switch',200,18,85),('switch',503,9,23)]:
        check(gateway[(mode,code),'runs']==runs and gateway[(mode,code),'losses']==lost)
        print('gateway (>=1 s), code, runs, lost legit slots',mode,code,runs,lost)
    recovery.sort()
    check((recovery[0],recovery[14],recovery[-1])==(600350401,1125062590,1420890529))
    print('losses',counts,'contrast and CI, denominator 1200',sum(contrast),draws[124],draws[4874])
    print('legit',affected,outcomes)
    print('refresh recovery ms, min, nearest-rank p50, max',recovery[0]/1e6,
          recovery[14]/1e6,recovery[-1]/1e6)


if __name__ == '__main__':
    run()
