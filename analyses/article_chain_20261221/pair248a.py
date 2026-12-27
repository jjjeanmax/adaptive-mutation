"""Passive identifiability checks on pinned local records. No model or worker."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import zlib

HERE = Path(__file__).resolve().parent
PINS = {
    'dispatch196.json': '1b56728e70f700fde867601194b6a3327fe184fe5f7f0864eba7f9bfd37b5af0',
    'moz196.json': '844ab174500b906c534ce18efcadcced50ed84dd8bceaba76158766de80c3ba3',
    'transfer196.json': '8c352fceb290d35d5f7b4b4154f0a9975962203e2f3e84d8c9a33b19e79cb6b6',
    'allocation196.json': 'b6c454d7c4bf32558a4fc5f8741ff90faa3ed47b1c5d99bdfb3656c5ff75970c',
    'records245b.zb64': 'bd035618a2df51a55cd24e8bb043ab6ac53953357a57a7ba2f356033a77bc427',
}


def require(ok):
    if not ok:
        raise ValueError('inconsistent aggregate or source')


def source(name):
    raw = (HERE/name).read_bytes()
    require(sha256(raw).hexdigest()==PINS[name])
    if name.endswith('.zb64'):
        raw = zlib.decompress(b64decode(raw.strip(),validate=True))
    return json.loads(raw)


def strict_pairs():
    original = source('moz196.json')
    more = source('transfer196.json')
    plans = source('dispatch196.json')
    allocations = source('allocation196.json')
    result = defaultdict(Counter)
    for group,jobs in allocations.items():
        rec = more[group]
        worker = rec['extra']
        manifest = rec.get('lists',plans)
        tasks = {r['task']:r for r in rec.get('data',original.get(group))['rows']}

        def signature(i):
            x = tasks[i]
            return (x['tools'], x['common']['name'], x['common']['size'],
                    worker[i]['extract']['scope'], manifest[i]['packages'],
                    [(z['name'],z['size']) for z in x['prior']])

        for i,j in combinations(jobs,2):
            if not (worker[i]['extract'] and worker[j]['extract']):
                continue
            if signature(i)!=signature(j):
                continue
            times = {'list':[], 'scope':[]}
            for t in (i,j):
                at = tasks[t]['common']['at']
                times['list'].append(at-manifest[t]['at'])
                times['scope'].append(at-worker[t]['extract']['at'])
                require(jobs[t]['dispatch']==jobs[t]['scheduler'])
            a,b = (set(jobs[t]['dispatch']) for t in (i,j))
            u,v = (set(jobs[t]['observed']) for t in (i,j))
            require(not (a and b) or (a & u and b & v))
            tag = 'missing' if not (a and b) else 'overlap' if a&v or b&u else 'distinct'
            for name,leads in times.items():
                require(min(leads)>=0)
                bucket = str(sum(v>0 for v in leads))
                result[name][bucket]+=1
                result[name+'_'+tag][bucket]+=1
            require(max(times['scope'])<=1)
    require(result['list']=={'0':27,'1':2,'2':14})
    require(result['scope']=={'0':37,'1':5,'2':1})
    require(sum(result['scope_distinct'].values())==36 and not result['scope_distinct']['2'])
    return result


def observed(row):
    # Preserve the order of the pairs and the order inside each pair.
    key = row['key']
    document,approved = row['approval']
    additions = tuple((k==key,s,tuple(cols)) for k,s,cols in row['adds'])
    require(document==key and all(ok for ok,_,_ in additions))
    require(row['values']==[37]*5 and row['amounts']==[74]*2)
    require(sorted(c for _,_,cols in additions for c in cols) in
            [[x for x in range(1,6) if x!=omit] for omit in range(1,6)])
    return (row['n'],tuple(row['amounts']),tuple(key[2:]),approved,additions)


def truth(row):
    # Only for the reference. Reconstruct the factor from recorded perturbations.
    y = row['arms']['control']['base']
    z = row['changed']
    require(y==37 and len(z)==10)
    effects = [b-y for b in z[1::2]]
    require(effects==[y-a for a in z[::2]] and sorted(effects)==[0,0,0,0,1])
    return row['owner'][1]==effects.index(1)+1


def best(groups,budget):
    # 0/1 choice of answering yes for each observational equivalence class.
    dp = [0]*(budget+1)
    for g in groups:
        cost = g[False]
        for b in range(budget,cost-1,-1):
            dp[b] = max(dp[b],dp[b-cost]+g[True])
    return dp[-1]


def limit(rows):
    groups = defaultdict(Counter)
    for row in rows:
        groups[observed(row)][truth(row)]+=1
    mixed = [g for g in groups.values() if len(g)==2]
    totals = sum(groups.values(),Counter())
    require(all(g[True]<=g[False] for g in groups.values()))
    budget = totals[False]//20
    return dict(n=len(rows),classes=len(groups),mixed=len(mixed),
                correspond=totals[True],differ=totals[False],
                mixed_yes=sum(g[True] for g in mixed),mixed_no=sum(g[False] for g in mixed),
                best_correct=sum(max(g.values()) for g in groups.values()),
                best_yes_zero=best(groups.values(),0),budget=budget,
                best_yes=best(groups.values(),budget))


def numerical():
    rows = source('records245b.zb64')['rows']
    by = {s:[r for r in rows if r['state']==s] for s in (0,7,8,9,10)}
    require(all(len(group)==200 for group in by.values()))
    require(Counter(map(observed,by[0]))==Counter(map(observed,by[8])))
    pair = by[0]+by[8]
    require(all(r['adds']==r['raw'] for r in pair))
    require(all(r['owner'][2]<r['available']<min(a['start'] for a in r['arms'].values())
                for r in pair))
    single = limit(pair)
    combined = limit(sum(by.values(),[]))
    require((single['classes'],single['mixed'],single['best_yes'])==(100,40,16))
    require((combined['classes'],combined['mixed'],combined['best_yes'])==(200,88,40))
    return dict(clean_vs_changed_copy=single,all_apparently_complete=combined)


if __name__=='__main__':
    print(json.dumps(dict(work=strict_pairs(),arithmetic=numerical(),
                          corporate=None,delivery=None),indent=2,sort_keys=True))
