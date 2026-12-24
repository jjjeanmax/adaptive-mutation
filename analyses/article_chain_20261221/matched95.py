"""Count paired GET windows offline. No object names or run IDs are exported."""
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import sys
import tarfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from audit91 import FILE, PROFILES, bisect_left, check, rows, runs, read, DUE, HORIZON
from matched93 import keys, outcome
from agreement95 import choices, NAMES
from score95 import schedule, START, STEP

METHODS = ('instant', 'later', 'retry_strict', 'uncertain_interval')


def anchors(log,ts,qs):
    clock = schedule(log)
    for i in range(0,len(log),4):
        t = START+STEP*i
        j = bisect_left(ts,t)-1
        stop = min(ts[j+1],HORIZON) if j+1<len(ts) else HORIZON
        later = log[i+1][1:4] if i+1<len(log) else (6,6,6)
        replies = dict(zip(NAMES,choices(log[i-1][1] if i else None,log[i][1],log[i][3],*later),
                           strict=True))
        valid, calls = [], []
        for method in METHODS:
            offset, call = replies[method]
            valid.append(i+offset<len(log) and clock[i+offset]<stop and clock[i+offset]<=t+DUE)
            calls.append(call)
        yield qs[j],None,valid,calls


def bounds(na,nb,ha,hb):
    """Sharp range of double successes over maximum-cardinality pairings."""
    check(0<=ha<=na and 0<=hb<=nb)
    return max(0,ha+hb-max(na,nb)),min(ha,hb)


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
        for j,m in enumerate(METHODS):
            ha = sum(x[3][j] and x[4][j]==0 for x in a)
            hb = sum(x[3][j] and x[4][j]==q for x in b)
            low,high = bounds(len(a),len(b),ha,hb)
            stats[m]['both_min'] += low
            stats[m]['both_max'] += high
            stats[m]['both_reverse'] += sum(x[3][j] and y[3][j] and x[4][j]==0 and y[4][j]==q
                                             for x,y in zip(reversed(a),reversed(b)))
        for x,y in zip(a,b):
            n += 1
            distinct[0].add(x[0])
            distinct[1].add(y[0])
            for j,m in enumerate(METHODS):
                left = outcome(0,x[4][j],x[3][j])
                right = outcome(q,y[4][j],y[3][j])
                c = stats[m]
                c['routine_'+left] += 1
                c['active_'+right] += 1
                c['both'] += int(left==right=='timely')
                c['active_called_routine'] += int(y[4][j]==0)
    for c in stats.values():
        check(c['both_min']<=c['both']<=c['both_max'])
        check(c['both_min']<=c['both_reverse']<=c['both_max'])
        for side in ('routine','active'):
            check(sum(c[side+'_'+k] for k in ('timely','late','unknown','excluded'))==n)
    return dict(pairs=n,resource_status_groups=overlap,routine_candidates=routine,
                active_candidates=positive,distinct_runs_by_side=list(map(len,distinct)),
                outcomes={m:dict(c) for m,c in stats.items()})


def analyze(root):
    records = runs(root)
    result = {}
    for mode in ('clean','loss'):
        path = HERE/(mode+'95_trace.json')
        digest = hashlib.sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
        check(read(mode+'95_result')['trace']==digest)
        log = rows(mode,95,['recurrence','joint50','onset'],records)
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
        with (HERE/'matched95.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        check(result==read('matched95'))
    for mode,row in result.items():
        for k in ('all','benign_runs'):
            print(mode,k)
            for i in range(5):
                part = [r[k][i] for r in row['by_profile'].values()]
                print(i+1, sum(x['pairs'] for x in part),
                    [sum(x['outcomes'][m].get('both',0) for x in part) for m in METHODS])
