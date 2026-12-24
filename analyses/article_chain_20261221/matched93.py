"""Count paired GET windows offline. No object names or run IDs are exported."""
from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit91 import FILE, PROFILES, anchors, bisect_left, check, rows, runs, read
from audit93 import METHODS


def keys(events,ts,mode):
    check(mode in ('clean','loss'))
    ordered = sorted(events,key=lambda e:e['received_s'])
    # An event belongs to at most one 200 ms occurrence interval.
    out = [None]*120
    for i,e in enumerate(ordered):
        if mode=='loss' and i%10==9:
            continue
        if e['source']!='http' or e['method']!='GET':
            continue
        t = Decimal(str(e['occurred_s']))*1000000000
        j = int(t//200000000)
        if not 0<=j<120 or e['received_s']>=(j+1)*4*.05:
            continue
        start = ts[bisect_left(ts,(j+1)*200000000)-1]
        # An older eligible candidate cannot replace a latest receipt
        # rejected at the true interval boundary.
        out[j] = None if t<start else (e['target'],e['path'],e['status'])
    return out


def outcome(q,c,valid):
    if c==6:
        return 'unknown'
    if c!=q:
        return 'excluded'
    return 'timely' if valid else 'late'


def compare(groups,q,strict):
    positive = routine = n = overlap = 0
    stats = {m:Counter() for m in METHODS}
    distinct = [set(),set()]
    for group in groups.values():
        a = sorted(x for x in group[0] if not strict or x[2])
        b = sorted(group[q])
        positive += len(b)
        routine += len(a)
        overlap += int(bool(a and b))
        for x,y in zip(a,b):
            n += 1
            distinct[0].add(x[0])
            distinct[1].add(y[0])
            for j,m in enumerate(METHODS):
                left = outcome(0,x[4][j],x[3])
                right = outcome(q,y[4][j],y[3])
                c = stats[m]
                c['routine_'+left] += 1
                c['active_'+right] += 1
                c['both'] += int(left==right=='timely')
                c['active_called_routine'] += int(y[4][j]==0)
    for c in stats.values():
        for side in ('routine','active'):
            check(sum(c[side+'_'+k] for k in ('timely','late','unknown','excluded'))==n)
    return dict(pairs=n,resource_status_groups=overlap,routine_candidates=routine,
                active_candidates=positive,distinct_runs_by_side=list(map(len,distinct)),
                outcomes={m:dict(c) for m,c in stats.items()})


def analyze(root):
    records = runs(root)
    result = {}
    for mode in ('clean','loss'):
        path = HERE/(mode+'93_trace.json')
        digest = hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
        check(read(mode+'93_result')['trace']==digest)
        log = rows(mode,93,METHODS,records)
        groups = {p:defaultdict(lambda:defaultdict(list)) for p in PROFILES}
        seen = set()
        with tarfile.open(root/FILE) as arc:
            for member in arc:
                if not (member.isfile() and '/runs/' in member.name and member.name.endswith('.json')):
                    continue
                r = json.load(arc.extractfile(member))
                uid = r['run_id']
                check(uid not in seen and uid in records)
                seen.add(uid)
                p,ts,qs = records[uid]
                plain = r['scenario']==0
                check(not plain or set(qs)=={0})
                keys0 = keys(r['events'],ts,mode)
                for i,(k,(y,_,valid,calls)) in enumerate(zip(keys0,anchors(log[uid],ts,qs),strict=True)):
                    if k is not None:
                        groups[p][k][y].append((uid,i,plain,valid,calls))
        check(seen==set(records))
        result[mode] = dict(trace=digest,by_profile={p:{
            k:[compare(groups[p],q,strict) for q in range(1,6)]
            for k,strict in [('all',False),('benign_runs',True)]} for p in PROFILES})
    return result


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    check(flags in ([],['--write']))
    result = analyze(Path(root))
    if flags:
        with (HERE/'matched93.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(result==read('matched93'))
    for mode,row in result.items():
        for k in ('all','benign_runs'):
            print(mode,k)
            for i in range(5):
                part = [r[k][i] for r in row['by_profile'].values()]
                print(i+1, sum(x['pairs'] for x in part),
                    [sum(x['outcomes'][m].get('both',0) for x in part) for m in METHODS])
