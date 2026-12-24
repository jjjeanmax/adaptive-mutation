"""Reconstruct six passive policies on the common archived series 98 clock.

The selector sees only the event-derived columns of the trace. Run identities,
phase intervals and operation pairs are confined to the post-hoc scoring path.
"""
from pathlib import Path
from collections import Counter, defaultdict
from hashlib import sha256
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import choice100
from audit98 import records
from cadence85 import changes
import score99 as stats
from score99 import START, STEP, HORIZON, PROFILES, MODES, read, require

RULES = ('control','agree','read','stable4','combo','strict')


def choose(log,i,name):
    """Return (index of last observation consumed, code), with 6 for uncertainty."""
    if name not in RULES or not 0 <= i < len(log):
        raise ValueError('invalid selector or offset')
    if name in ('control','agree'):
        return choice100.choose(log,i,name)
    if name != 'stable4':
        first = log[i][3]
        if first == 3 and log[i][4] == 3:
            return i,3
        # Neither an uncertain observation nor an unconfirmed 3 can cause
        # an immediate decision in agree. Never read beyond the reply tick.
        if first in (3,6) and i+1 < len(log) and log[i+1][3] == 3:
            return i+1,3
    k,q = choice100.choose(log,i,'agree')
    if name != 'read' and k == i+2 and q == 4:
        confirmed = log[k][4] == 4 or (name != 'strict' and log[k-1][4] == 4)
        if not confirmed and log[k][21] < 950_000:
            return k,6
    return k,q


PAIRS = ((0,3),(0,5),(3,5),(4,5))
GRIDS = range(4)
COMMON = 118
GROUPS = ('all','q34','q45','return0','q1','q2','q3','q4','q5')
WINDOW = ('n','hit','wrong','late','unknown','use_n','use_hit','use_wrong','use_late',
          'use_unknown','use_changed','false_active','false_routine','use_false_active',
          'use_false_routine','wholly_routine','routine_alert','pass_both','passed','pass_use',
          'gained','lost','new_wrong','removed_wrong')


def transition_counts(table,steps,ts,qs):
    """All reference transitions count even when there is no query in time."""
    spans = [(a,q,min(b,HORIZON)) for a,q,b in zip(ts,qs,[*ts[1:],HORIZON],strict=True)
             if a < HORIZON]
    for m in RULES:
        cuts,arrivals,calls = map(list,zip(*steps[m]))
        require(all(a<b for a,b in zip(arrivals,arrivals[1:])), 'receipt order')
        outcomes = list(changes(dict(cuts=cuts, arrivals=arrivals, calls=calls, segments=spans)))
        if m=='control':
            base = outcomes
        for (_,prev,_),r,b in zip(spans[:-1],outcomes,base,strict=True):
            q = r['q']
            names = ['all','q'+str(q) if q else 'return0']
            if (prev,q) in ((3,4),(4,5)):
                names.append(f'q{prev}{q}')
            for name in names:
                c = table[m][name]
                c['n'] += 1
                c['no_opportunity'] += int(r['no_opportunity'])
                for field in ('hit','paired'):
                    c[field] += int(r[field])
                    c['gained_'+field] += int(r[field] and not b[field])
                    c['lost_'+field] += int(b[field] and not r[field])


def pair_counts(groups):
    results = {}
    for a,b in PAIRS:
        item = stats.compare(groups,a,b,benign=a==0)
        out = item['outcomes']
        item['outcomes'] = {name:out[slot] for name,slot in zip(RULES,stats.SLOTS,strict=True)}
        results[f'q{a}_q{b}'] = item
    return results


def grid():
    return [{m:{p:stats.blank() for p in PROFILES} for m in RULES} for _ in GRIDS]


def reduce_grid(full,tail,previous):
    """Remove only the last one or two requests per schedule for a matched denominator."""
    out = {m:[] for m in RULES}
    for g in GRIDS:
        for m in RULES:
            count = Counter()
            for p in PROFILES:
                cells = full[g][m][p]
                if tail is not None:
                    for row,extra in zip(cells,tail[g][m][p],strict=True):
                        row.subtract(extra)
                count.update(stats.finish(cells))
            if tail is None and m in ('control','agree'):
                require(count==previous['totals'][str(g)][m], 'reference counters')
            n = 216 * (COMMON if tail is not None else (119 if g else 120))
            require(count['n']==n, 'wrong denominator')
            out[m].append(count)
    for m in RULES:
        for t,b in zip(out[m],out['control'],strict=True):
            require(t['hit']==b['hit']+t['gained']-t['lost'] and
                    t['wrong']==b['wrong']+t['new_wrong']-t['removed_wrong'],'paired changes')
    return {m:dict(grids=out[m],stable=[sum(all(full[g][m][p][q]['pass_both'] for g in GRIDS)
                                           for p in PROFILES) for q in range(6)]) for m in RULES}


def condition(mode,archives,truth):
    old = read(mode+'98_trace')
    previous = read(mode+'100_paired')
    digest = stats.sha(HERE/(mode+'98_trace.json'))
    require(digest==previous['input_sha256']==read(mode+'98_result')['trace'] and
            old['mode']==mode and old['selection']==stats.PIN, 'archived inputs')
    full,tail = grid(),grid()
    test = {m:stats.blank() for m in RULES}
    switches = [{m:{k:Counter() for k in GROUPS} for m in RULES} for _ in GRIDS]
    alerts = [{m:set() for m in RULES} for _ in GRIDS]
    pairs = defaultdict(lambda:defaultdict(list))
    signatures = {m:sha256() for m in RULES}
    seen = set()
    for pos,((uid,log),(run,_,batch)) in enumerate(zip(old['runs'],stats.streams(archives,mode),strict=True)):
        part = 'r05' if pos<36 else 'r06'
        require(uid==run['run_id'] and (part,uid) not in seen,'run order')
        seen.add((part,uid))
        p,ts,qs,routine = truth[part][uid]
        refs = stats.visible(batch,run['events'],ts) if pos>=36 else None
        clock = stats.schedule(log)
        seq = [{m:[] for m in RULES} for _ in GRIDS]
        for i in range(len(log)):
            g = i%4
            if refs is None and g:
                continue
            t = START+STEP*i
            base = None
            valid,answers = [],[]
            for m in RULES:
                j,v = choose(log,i,m)
                signatures[m].update(bytes((j-i,v)))
                cells = test[m] if refs is None else full[g][m][p]
                q,ok,mark = stats.score(cells,ts,qs,t,clock[j],v,routine,j-i,HORIZON,base)
                if refs is not None:
                    seq[g][m].append((t,clock[j],v))
                    if routine and v not in (0,6):
                        alerts[g][m].add(uid)
                    if i//4>=COMMON:
                        stats.score(tail[g][m][p],ts,qs,t,clock[j],v,routine,j-i,HORIZON,base)
                if m=='control':
                    base = mark
                if not g:
                    valid.append(ok)
                    answers.append(v)
            if not g and refs is not None and refs[i//4] is not None:
                pairs[p,refs[i//4]][q].append((uid,i//4,routine,valid,answers))
        if refs is not None:
            for g in GRIDS:
                transition_counts(switches[g],seq[g],ts,qs)
    require(seen=={(part,uid) for part,rows in truth.items() for uid in rows},'population')
    counts = reduce_grid(full,None,previous)
    shared = reduce_grid(full,tail,previous)
    matched = pair_counts(pairs)
    first = {m:stats.finish(test[m]) for m in RULES}
    for m in ('control','agree'):
        require(first[m]==previous['r05'][m] and counts[m]['stable']==previous['stable'][m],
                'previous held or shifted')
        for k,r in switches[0][m].items():
            require(all(v==previous['changes'][m][k][key] for key,v in r.items()),'transitions')
        for k,row in matched.items():
            other = previous['matched'][k]
            require(row['pairs']==other['pairs'] and row['outcomes'][m]==other['outcomes'][m],
                    'matched readings')
    return dict(counts=counts,common=shared,r05=first,switches=switches,matched=matched,
                alerts=alerts,trace=digest,choices={m:h.hexdigest() for m,h in signatures.items()})


def pool(rows,fields=None):
    count = Counter()
    for row in rows:
        count.update(row)
    return {k:count[k] for k in fields} if fields else dict(count)


def method(all_modes,m):
    results = list(all_modes.values())
    output = dict(r05=pool((r['r05'][m] for r in results),WINDOW))
    for label in ('counts','common'):
        output[label] = dict(
            grids=[pool((r[label][m]['grids'][g] for r in results),WINDOW) for g in GRIDS],
            stable=[sum(r[label][m]['stable'][q] for r in results) for q in range(6)])
    output['changes'] = [{k:pool(r['switches'][g][m][k] for r in results)
                          for k in GROUPS} for g in GRIDS]
    output['alerts'] = [dict(replays=sum(len(r['alerts'][g][m]) for r in results),
                             records=len(set.union(*(r['alerts'][g][m] for r in results))))
                        for g in GRIDS]
    output['matched'] = {}
    for k in results[0]['matched']:
        n = sum(r['matched'][k]['pairs'] for r in results)
        c = pool(r['matched'][k]['outcomes'][m] for r in results)
        require(c['delta_min']<=c['delta']<=c['delta_max'] and
                c['delta']==c['gained']-c['lost'],'paired contrasts')
        output['matched'][k] = dict(c,n=n)
    return output


def summarize(root):
    truth = {s:records(root,s) for s in ('r05','r06')}
    archives = stats.data(root)
    all_modes = {}
    for mode in MODES:
        all_modes[mode] = condition(mode,archives,truth)
        print(mode,'verified',flush=True)
    results = {m:method(all_modes,m) for m in RULES}
    for m,r in results.items():
        require(r['r05']['n']==25920,'held total')
        for g in GRIDS:
            require(r['changes'][g]['all']['n']==15564 and r['changes'][g]['q34']['n']==930 and
                    r['common']['grids'][g]['n']==152928,'population')
    return dict(offsets_ms=[0,50,100,150],common_requests=COMMON,methods=results,
                sources={k:dict(trace=v['trace'],choices=v['choices']) for k,v in all_modes.items()})


if __name__=='__main__':
    folder,*args = sys.argv[1:]
    result = summarize(Path(folder))
    stats.write('paired101_result',result,args)
    for m,r in result['methods'].items():
        print(m,[g['pass_both'] for g in r['counts']['grids']],sum(r['counts']['stable']),
              r['changes'][0]['all']['hit'],r['matched']['q0_q3']['both'])
