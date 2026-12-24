"""Paired r06 diagnostic of selective95 with and without older receipts.

For each matched request, reset the state and feed empty batches before
t-200 ms. Retain all later receipts up to the normal stopping cut. The
clock is the original absolute clock. Source flags and timestamps never
change. The reference is the stream's phase at t-, not a task label.
Only labels are scored. A new measurement of delivery is not attempted.
"""
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import measure96 as w
import matched96 as m
from phase_replay.replay import runs
from score96 import require, read, reference, RULES

SELECT = RULES.index('selective95')
CONTRASTS = ((0,5,True),(0,3,True),(4,5,False),(0,5,False),(0,3,False))
BUNDLE = None


def initialize():
    global BUNDLE
    BUNDLE = w.measure95.load(w.measure95.PIN)


def predict(key,t,batch):
    state,heads,models = BUNDLE
    status,y,z,pair = state.cut(key,t,batch,w.SOURCES)
    d = heads['density'].score(y,status) if z is None else heads['recurrence'].score(z,status)
    p,_ = models['onset'].score(pair)
    return w.code(d.possible),w.code(p)


def answer(rows,i):
    current,onset = rows[i]
    if current != 6 and current == onset:
        return 0,current
    return (1,rows[i+1][0]) if i+1<len(rows) else (1,6)


def truncated(batches,i,key,step,close):
    """Reset for each request. Recover the exact clock through empty updates."""
    require(i in range(0,len(batches),4),'request index')
    try:
        # A non-initial 200 ms interval consists of four 50 ms batches ending at t.
        for k in range(i+1):
            t,batch = batches[k]
            now = step(key,t,batch if k>i-4 else [])
        if now[0] != 6 and now[0] == now[1]:
            return 0,now[0]
        if i+1 == len(batches):
            return 1,6
        t,batch = batches[i+1]
        return 1,step(key,t,batch)[0]
    finally:
        close(key)


def replay(payload):
    ordinal,events,expected,selected = payload
    state = BUNDLE[0]
    batches = list(w.slices(events,[j/20 for j in range(4,481)]))
    require(len(batches)==len(expected)==477,'grid')
    scope = ('full',str(ordinal))
    try:
        actual = [predict(scope,t,batch) for t,batch in batches]
        require(actual==expected, 'full recurrence or onset changed')
    finally:
        state.close(scope)
    out = {}
    for i in selected:
        key = (str(ordinal),str(i))
        full = answer(actual,i)
        cold = truncated(batches,i,key,predict,state.close)
        require(i or cold==full,'no older history at t=200 ms')
        out[i] = full,cold
    return out


def pairings(groups,left,right,benign):
    pairs = []
    for group in groups.values():
        a = sorted((x for x in group.get(left,()) if not benign or x[2]),key=lambda x:x[:2])
        b = sorted(group.get(right,()),key=lambda x:x[:2])
        pairs.extend(zip(a,b))
    return pairs


def matched(groups, saved):
    sets = {}
    wanted = defaultdict(set)
    for left,right,plain in CONTRASTS:
        ref = saved['q4_q5'] if left==4 else saved['benign_runs' if plain else 'all'][right-1]
        pairs = pairings(groups,left,right,plain)
        hits = 0
        for a,b in pairs:
            hits += int(a[3][SELECT] and b[3][SELECT] and a[4][SELECT]==left and b[4][SELECT]==right)
            for x in (a,b):
                wanted[x[0]].add(x[1]*4)
        require(len(pairs)==ref['pairs'] and hits==ref['outcomes']['selective95']['both'],
                'different matched population')
        sets[left,right,plain] = pairs
    return sets,wanted


def comparison(pairs,left,right,outputs):
    counters = Counter(dict.fromkeys(('pairs','same_offsets','same_offsets_full_both',
                     'same_offsets_cold_both','both_immediate','both_immediate_full_both',
                     'both_immediate_cold_both','only_full','only_cold','both_methods','neither'),0))
    metrics = ('both','left_correct','left_unknown','left_wrong','left_deferred',
               'right_correct','right_unknown','right_wrong','right_deferred')
    counts = {name:Counter(dict.fromkeys(metrics,0)) for name in ('full','cold')}
    for a,b in pairs:
        x,y = (outputs[item[0]][4*item[1]] for item in (a,b))
        require(x[0][1]==a[4][SELECT] and y[0][1]==b[4][SELECT], 'different selected answer')
        counters['pairs'] += 1
        same = x[0][0]==x[1][0] and y[0][0]==y[1][0]
        direct = same and not x[0][0] and not y[0][0]
        counters['same_offsets'] += same
        counters['both_immediate'] += direct
        success = []
        for j,(name,c) in enumerate(counts.items()):
            for role,(deferred,code),q in [('left',x[j],left),('right',y[j],right)]:
                c[role+'_deferred'] += deferred
                mark = 'correct' if code==q else 'unknown' if code==6 else 'wrong'
                c[role+'_'+mark] += 1
            hit = x[j][1]==left and y[j][1]==right
            success.append(hit)
            c['both'] += hit
            counters['same_offsets_'+name+'_both'] += same and hit
            counters['both_immediate_'+name+'_both'] += direct and hit
        counters[('neither','only_cold','only_full','both_methods')[2*success[0]+success[1]]] += 1
    for name,c in counts.items():
        require(c['both']==counters['only_'+name]+counters['both_methods'],'paired count')
        for side in ('left','right'):
            require(sum(c[side+'_'+k] for k in ('correct','wrong','unknown'))==len(pairs),'population')
    return dict(counters,**counts)


def run(root):
    trace = read('clean96_trace')
    entry = read('matched96')['clean']
    digest = w.sha(HERE/'clean96_trace.json')
    require(entry['trace']==read('clean96_result')['trace']==digest and trace['selection']==w.PIN
            and trace['mode']=='clean' and trace['methods']==list(w.METHODS),'input')
    records = runs(root,'r06')
    groups = defaultdict(lambda:defaultdict(list))
    inputs = []
    for (r,_,events),(uid,log) in zip(w.streams(records,'clean'),trace['runs'][36:],strict=True):
        require(r['run_id']==uid and all(r['source_status'][s]=='available' for s in w.SOURCES),
                'record or missing source')
        ts,qs = reference(r)
        refs = m.visible(events,r['events'],ts)
        for k,(ref,(q,valid,calls)) in enumerate(zip(refs,m.anchors(log,ts,qs),strict=True)):
            if ref is not None:
                groups[r['profile'],ref][q].append((uid,k,r['scenario']==0,valid,calls))
        inputs.append((uid,events,[(row[1],row[4]) for row in log]))
    require(len(inputs)==216,'r06 size')
    sets,wanted = matched(groups,entry['totals'])
    jobs = ((i,events,expected,sorted(wanted[uid])) for i,(uid,events,expected) in enumerate(inputs))
    with ProcessPoolExecutor(max_workers=4,initializer=initialize) as pool:
        out = {row[0]:results for row,results in zip(inputs,pool.map(replay,jobs),strict=True)}
    results = {}
    for (left,right,plain),pairs in sets.items():
        name = f'q{left}_q{right}' + ('_benign' if plain else '_all')
        results[name] = comparison(pairs,left,right,out)
    return dict(mode='clean',rule='selective95',trace=digest,selection=w.measure95.PIN,
                full_cuts_verified=sum(len(x[2]) for x in inputs),
                truncated_requests=sum(map(len,out.values())),comparisons=results,
                target='Stream phase immediately before t. No receipt-time or deadline scoring.',
                intervention='Omit receipts strictly before t minus 200 ms per request. '
                'Preserve clock and later receipts, including any optional 50 ms follow-up.')


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    require(flags in ([],['--write']),'arguments')
    d = run(Path(root))
    if flags:
        with (HERE/'cold97_result.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(d,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        require(d==read('cold97_result'),'changed recount')
    for key,c in d['comparisons'].items():
        print(key,c['pairs'],c['full']['both'],c['cold']['both'],c['only_full'],c['only_cold'])
