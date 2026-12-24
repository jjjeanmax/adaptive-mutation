"""Matched read diagnostic on the same recorded requests across six rules."""
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import matched96
from matched96 import visible, keys
from score98 import (MODES, RULES, START, STEP, DUE, HORIZON, PROFILES, read,
                     reference, replies, require, schedule)

# Use the common matching solver, which takes slot 0 as its reference.
SLOTS = ('selective95','selective_volume','selective_constant','instant','volume','constant')
ORDER = tuple(RULES.index(k) for k in SLOTS)


def anchors(log, ts, qs):
    clock = schedule(log)
    for i in range(0,len(log),4):
        t = START+STEP*i
        j = bisect_left(ts,t)-1
        stop = min(ts[j+1],HORIZON) if j+1<len(ts) else HORIZON
        valid,calls = [],[]
        options = replies(log[i],log[i+1] if i+1<len(log) else None)
        for k in ORDER:
            off,call = options[k]
            valid.append(i+off<len(log) and clock[i+off]<stop and clock[i+off]<=t+DUE)
            calls.append(call)
        yield qs[j],valid,calls


def contrasts(groups):
    outputs = {}
    for a,b in [(0,3),(0,5),(3,5),(4,5)]:
        row = matched96.compare(groups,a,b,benign=a==0)
        old = row.pop('outcomes')
        row['outcomes'] = {name:old[k] for name,k in zip(SLOTS,matched96.RULES,strict=True)}
        outputs[f'q{a}_q{b}'] = row
    return outputs


def paired(pairs):
    summary = {}
    for j in (4,5):
        d = Counter(dict.fromkeys(['gained','lost','new_wrong','removed_wrong','n'],0))
        for key,n in pairs.items():
            cells = key.split('/')
            require(len(cells)==6 and set(cells)<={'hit','wrong','unknown','late'} and
                    type(n) is int and n>0,'bad pairs')
            a,b = cells[3],cells[j]
            d.update(n=n, gained=n*(a!='hit' and b=='hit'),lost=n*(a=='hit' and b!='hit'),
                     new_wrong=n*(a!='wrong' and b=='wrong'),removed_wrong=n*(a=='wrong' and b!='wrong'))
        summary[RULES[j]] = d
    return summary


def aggregate(rows):
    scores = {}
    for m in RULES:
        groups = [row['r06'][m] for row in rows]
        counts = {k:sum(c[k] for c in groups) for k in groups[0]}
        failed = []
        for row in rows:
            for p in PROFILES:
                for q,c in enumerate(row['profiles'][p][m]):
                    if not c['pass_both']:
                        failed.append([row['mode'],p,q,*[c[k] for k in
                                      ('n','hit','wrong','use_n','use_hit','use_wrong')]])
        require(len(failed)+counts['pass_both']==108,'groups')
        scores[m] = dict(counts=counts,failed=failed)
        if m in RULES[:3]:
            bins = [sum((Counter(row['confidence'][m]['bins'][i]) for row in rows),Counter())
                    for i in range(10)]
            n = sum(c['n'] for c in bins)
            scores[m]['probability'] = dict(n=n, brier6=sum(c['six_squared'] for c in bins)/(n*10**12),
                ece=sum(abs(c['right']*1000000-c['ppm']) for c in bins)/(n*1000000))
    pairs = paired(sum((Counter(r['pairs']) for r in rows),Counter()))
    baseline = scores['selective95']['counts']
    for m,d in pairs.items():
        comp = scores[m]['counts']
        require(baseline['hit']+d['gained']-d['lost']==comp['hit'] and
                baseline['wrong']+d['new_wrong']-d['removed_wrong']==comp['wrong'] and
                comp['n']==d['n']==155520,'common denominator')
    return dict(scores=scores,pairs=pairs)


def analyze(root):
    import measure98 as m
    records = m.data(root)
    result = aggregate([read(mode+'98_result') for mode in MODES])
    result['matched'] = {}
    for mode in MODES:
        trace = read(mode+'98_trace')
        digest = m.sha(HERE/(mode+'98_trace.json'))
        require(read(mode+'98_result')['trace']==digest and trace['selection']==m.PIN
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
        result['matched'][mode] = dict(trace=digest,by_profile={p:contrasts(groups[p]) for p in PROFILES},
                            totals=contrasts(pooled))
    return result


if __name__=='__main__':
    root,*flags = sys.argv[1:]
    require(flags in ([],['--write']),'usage')
    result = analyze(Path(root))
    if flags:
        with (HERE/'contrast98_result.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=1,sort_keys=True)
            f.write('\n')
    else:
        require(result==read('contrast98_result'),'different comparison')
    print(result['pairs'])
