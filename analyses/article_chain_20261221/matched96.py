"""Paired GET diagnostic on frozen r06 responses. No names or identifiers are exported."""
from bisect import bisect_left
from collections import Counter, defaultdict
from decimal import Decimal
from functools import lru_cache
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from matched93 import keys, outcome
from matched95 import bounds
from score96 import (MODES, RULES, START, STEP, DUE, HORIZON, PROFILES, read,
                     reference, replies, require, schedule)

NS = 1_000_000_000
STATUS = ('timely','late','unknown','excluded')
COUNTS = ('both','both_min','both_max','both_reverse','delta','delta_min','delta_max',
          'gained','lost','left_as_right','right_as_left',
          *(s+'_'+k for s in ('left','right') for k in STATUS))


def visible(events, original, ts):
    """Last received GET from this 200 ms interval, under the same rule as matched93."""
    refs = {}
    for e in original:
        if e['source']=='http' and e['method']=='GET':
            k = (e['occurred_s'],e['status'],e['bytes'])
            v = (e['target'],e['path'],e['status'])
            require(refs.setdefault(k,v)==v,'ambiguous original object')
    out = [None]*120
    previous = -1
    for e in events:
        received = e['received_s']
        require(previous<=received and e['occurred_s']<=received,'invalid receipt')
        previous = received
        if e['source']!='http' or e['method']!='GET':
            continue
        t = Decimal(str(e['occurred_s']))*NS
        j = int(t//START)
        if not 0<=j<120 or received>=(j+1)*4*.05:
            continue
        first = ts[bisect_left(ts,(j+1)*START)-1]
        k = (e['occurred_s'],e['status'],e['bytes'])
        require(k in refs,'unknown original')
        # Never backfill with an earlier event on the wrong side of a transition.
        out[j] = refs[k] if t>=first else None
    return out


def anchors(log,ts,qs):
    """Timely requires a match at request, before change and before right censoring."""
    clock = schedule(log)
    for i in range(0,len(log),4):
        t = START+STEP*i
        j = bisect_left(ts,t)-1
        stop = min(ts[j+1],HORIZON) if j+1<len(ts) else HORIZON
        valid,calls = [],[]
        for off,call in replies(log[i],log[i+1] if i+1<len(log) else None):
            valid.append(i+off<len(log) and clock[i+off]<stop and clock[i+off]<=t+DUE)
            calls.append(call)
        require(len(valid)==len(RULES),'missing rule')
        yield qs[j],valid,calls


@lru_cache(maxsize=16384)
def extreme(a,b,sign):
    """Exact 4-by-4 integer transportation problem for a common pairing.

    Row/column types encode instant success in bit 0 and candidate success in
    bit 1. Demand is min(left, right) so no method may discard a pair. Solve
    by shortest augmenting paths including reverse arcs for reassignment.
    """
    require(sign in (-1,1) and len(a)==len(b)==4 and
            all(type(v) is int and v>=0 for v in a+b),'bad margins')
    n = min(sum(a),sum(b))
    cap = [[0]*10 for _ in range(10)]
    cost = [[0]*10 for _ in range(10)]
    for i in range(4):
        cap[0][i+1] = a[i]
        cap[i+5][9] = b[i]
        for j in range(4):
            cap[i+1][j+5] = n
            delta = int(bool(i & j & 2)) - int(bool(i & j & 1))
            cost[i+1][j+5] = sign*delta
            cost[j+5][i+1] = -sign*delta
    total = 0
    while n:
        dist = [float('inf')]*10
        dist[0] = 0
        pred = [None]*10
        for _ in range(9):
            changed = False
            for i in range(9):
                for j in range(1,10):
                    if cap[i][j] and dist[i]+cost[i][j]<dist[j]:
                        pred[j] = i
                        dist[j] = dist[i]+cost[i][j]
                        changed = True
            if not changed:
                break
        path = []
        j = 9
        while j!=0:
            i = pred[j]
            require(i is not None and len(path)<9,'infeasible pairing')
            path.append((i,j))
            j = i
        take = min(n,*(cap[i][j] for i,j in path))
        for i,j in path:
            cap[i][j] -= take
            cap[j][i] += take
        total += take*dist[9]
        n -= take
    return sign*total


def margins(rows,q,j):
    counts = [0]*4
    for item in rows:
        hit = lambda k: item[3][k] and item[4][k]==q
        counts[int(hit(0))+2*int(hit(j))] += 1
    return tuple(counts)


def compare(groups,left,right,benign=False):
    """No replacement in a single contrast. Different contrasts may reuse a window."""
    require(0<=left<right<=5 and (not benign or left==0),'contrast')
    n = overlap = na = nb = same_run = 0
    stats = {m:Counter(dict.fromkeys(COUNTS,0)) for m in RULES}
    distinct = [set(),set()]
    for group in groups.values():
        a = sorted((x for x in group.get(left,()) if not benign or x[2]),key=lambda x:x[:2])
        b = sorted(group.get(right,()),key=lambda x:x[:2])
        na += len(a)
        nb += len(b)
        if not a or not b:
            continue
        overlap += 1
        for j,m in enumerate(RULES):
            ca,cb = margins(a,left,j),margins(b,right,j)
            lo,hi = bounds(len(a),len(b),sum(ca[2:]),sum(cb[2:]))
            c = stats[m]
            c['both_min'] += lo
            c['both_max'] += hi
            c['delta_min'] += extreme(ca,cb,1)
            c['delta_max'] += extreme(ca,cb,-1)
            c['both_reverse'] += sum(x[3][j] and y[3][j] and x[4][j]==left and y[4][j]==right
                                     for x,y in zip(reversed(a),reversed(b)))
        for x,y in zip(a,b):
            n += 1
            same_run += int(x[0]==y[0])
            distinct[0].add(x[0])
            distinct[1].add(y[0])
            base = x[3][0] and y[3][0] and x[4][0]==left and y[4][0]==right
            for j,m in enumerate(RULES):
                l = outcome(left,x[4][j],x[3][j])
                r = outcome(right,y[4][j],y[3][j])
                c = stats[m]
                c['left_'+l] += 1
                c['right_'+r] += 1
                good = l==r=='timely'
                c['both'] += int(good)
                c['gained'] += int(good and not base)
                c['lost'] += int(base and not good)
                c['delta'] += int(good)-int(base)
                c['left_as_right'] += int(x[4][j]==right)
                c['right_as_left'] += int(y[4][j]==left)
    for c in stats.values():
        require(c['both_min']<=c['both']<=c['both_max']<=n and
                c['both_min']<=c['both_reverse']<=c['both_max'],'count bounds')
        require(c['delta_min']<=c['delta']<=c['delta_max'] and
                c['delta']==c['gained']-c['lost']==c['both']-stats['instant']['both'],'delta bounds')
        for side in ('left','right'):
            require(sum(c[side+'_'+k] for k in STATUS)==n,'denominator')
    return dict(pairs=n,resource_status_groups=overlap,left_candidates=na,right_candidates=nb,
                same_run_pairs=same_run,distinct_runs_by_side=list(map(len,distinct)),
                outcomes={m:dict(c) for m,c in stats.items()})

def contrasts(groups):
    result = {k:[compare(groups,0,q,strict) for q in range(1,6)]
              for k,strict in [('all',False),('benign_runs',True)]}
    result.update(q3_q5=compare(groups,3,5),q4_q5=compare(groups,4,5))
    return result


def analyze(root):
    import measure96 as m
    records = m.data(root)
    result = {}
    for mode in MODES:
        trace = read(mode+'96_trace')
        digest = m.sha(HERE/(mode+'96_trace.json'))
        require(read(mode+'96_result')['trace']==digest and trace['selection']==m.PIN
                and trace['methods']==list(m.METHODS) and trace['mode']==mode,'trace')
        groups = {p:defaultdict(lambda:defaultdict(list)) for p in PROFILES}
        seen = set()
        for pos,((row,_,events),(uid,log)) in enumerate(zip(
                m.streams(records,mode),trace['runs'],strict=True)):
            require(row['run_id']==uid,'run order')
            if pos<36:
                continue
            require(uid not in seen,'duplicate run')
            seen.add(uid)
            profile = row['profile']
            ts,qs = reference(row)
            plain = row['scenario']==0
            require(not plain or set(qs)=={0},'invalid routine label')
            refs = visible(events,row['events'],ts)
            if mode in ('clean','loss'):
                require(refs==keys(row['events'],ts,mode),'different GET windows')
            for i,(ref,(q,valid,calls)) in enumerate(zip(refs,anchors(log,ts,qs),strict=True)):
                if ref is not None:
                    groups[profile][ref][q].append((uid,i,plain,valid,calls))
        require(len(seen)==216,'r06 population')
        # Preserve profile in pooled keys. No cross-profile pairing.
        pooled = {(p,k):g for p in PROFILES for k,g in groups[p].items()}
        result[mode] = dict(trace=digest,by_profile={p:contrasts(groups[p]) for p in PROFILES},
                            totals=contrasts(pooled))
    return result


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    require(flags in ([],['--write']),'usage')
    result = analyze(Path(root))
    if flags:
        with (HERE/'matched96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        require(result==read('matched96'),'different comparison')
    print(*RULES)
    for mode,row in result.items():
        t = row['totals']
        for k,r in [('q0_q5',t['benign_runs'][4]),('q3_q5',t['q3_q5']),('q4_q5',t['q4_q5'])]:
            d = r['outcomes']['duration']
            print(mode,k,r['pairs'],[r['outcomes'][m]['both'] for m in RULES],
                  'duration-instant',d['delta_min'],d['delta_max'])
