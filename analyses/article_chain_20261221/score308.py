"""Score immutable dispatcher replies at calls and at later clock samples separately."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture308 as c
import inputs308 as x
from score306 import enough


def add(row, code, target):
    row['n'] += 1
    row['ok' if code==target else 'unknown' if code==6 else 'wrong'] += 1


def first(row, seq, q):
    row['n'] += 1
    valid = [item for item in seq if item[1]]
    row['eligible'] += bool(valid)
    row['identified'] += bool(seq)
    row['first_raw'] += bool(seq and seq[0][0]==q)
    row['first'] += bool(seq and seq[0]==(q,True))
    row['first_wrong'] += bool(seq and seq[0][1] and seq[0][0] not in (q,6))
    row['any'] += any(code==q for code,_ in valid)
    row['wrong'] += any(code not in (q,6) for code,_ in valid)
    row['premature'] += q!=0 and any(code==0 for code,_ in valid)


def evaluate(part, mode, corpus, pairs):
    path = c.path(part,mode)
    pins = json.loads((x.HERE/'pins308.json').read_bytes())
    for f in [*(x.HERE/n for n in c.FILES),path]:
        x.check(pins[f.name]==x.sha(f))
    data = path.read_bytes()
    outputs = c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = c.sha256()
    info = Counter()
    cells, onset, overlap, totals, reliability = (defaultdict(Counter) for _ in range(5))
    tails = []
    for r, matched in zip(corpus,pairs,strict=True):
        info['unassigned'] += r['missing']
        agent = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        phase = [a['state'] for a in r['truth']]
        stop = r['stop']*x.UNIT
        profile = r['profile']
        streak = defaultdict(list)
        ever_zero = set()
        hit = {}
        end = 0
        for e,j in x.queries(r,mode):
            t,slot,k,m,start,aux = e
            digest.update(c.WIRE.pack(*e))
            lag,u,w,pu,pw = next(outputs)
            x.check(lag>0 and max(u,w)<=6 and max(pu,pw)<=10000)
            info['events'] += 1
            info['queued'] += int(t<end)
            end = max(t,end)+lag
            info['peak_ns'] = max(info['peak_ns'],end-t)
            if k==2:
                x.check((u,w,pu,pw)==(6,6,0,0))
                continue
            tails.append(end-t)
            kind = 'call' if k else 'clock'
            when = t*x.UNIT
            h = bisect_right(edges,when)-1
            x.check(h>=0)
            q = phase[h] if slot==agent else 0
            limit = min(stop, (t+x.DUE)*x.UNIT)
            if slot==agent and h+1<len(edges):
                limit = min(limit,edges[h+1])
            strict = True
            if k:
                s,a,method,done,status,hidden,ref,idx,http,key = r['calls'][j]
                x.check((s,a,method)==(t,slot,m) and q==ref)
                info['bad_start'] += int(s>=http)
                info['moved'] += int(idx!=h)
                info['omitted'] += int(not aux)
                strict = s<http and (slot!=agent or idx==h)
                limit = min(limit,http*x.UNIT)
                # Compare the first identifiable request per reference interval,
                # keeping a mismatched first timestamp in that denominator.
                if slot==agent:
                    h = idx
                    x.check(q==phase[h])
            timely = strict and end*x.UNIT<limit
            info[kind+'_late'] += int(not timely)
            info[kind+'_all'] += 1
            for name,code,conf in (('open',u,pu),('late',w,pw)):
                x.check((code==6)==(conf<8564))
                kept = code if timely else 6
                prefix = name+'/'+kind
                add(totals[prefix],kept,q)
                add(totals[prefix+'/raw'],code,q)
                add(cells[f'{prefix}/{profile}/{q}'],kept,q)
                if kept!=6:
                    b = reliability[prefix]
                    b['n'] += 1
                    b['ok'] += int(kept==q)
                    b['confidence_1e4'] += conf
                    b['sq_1e8'] += (conf-10000*int(kept==q))**2
                if k:
                    hit[name,key] = (code==q,kept==q)
                if slot==agent and h>0 and edges[h]<stop:
                    in_window = (timely and edges[h]<when and
                                 end*x.UNIT<edges[h]+x.DUE*x.UNIT)
                    streak[prefix,h].append((code,in_window))
                    if kept==0 and q!=0:
                        ever_zero.add((prefix,h))
        for h,t in enumerate(edges):
            if h==0 or t>=stop:
                continue
            q = phase[h]
            for prefix in ('open/call','late/call','open/clock','late/clock'):
                seq = streak[prefix,h]
                for scope in ('all',profile) if profile!='all' else ('all',):
                    r0 = onset[f'{prefix}/{scope}/{q}']
                    first(r0,seq,q)
                    r0['any_premature'] += int((prefix,h) in ever_zero)
        for group, links in matched.items():
            for name in ('open','late'):
                row = overlap[name+'/'+group]
                for a,b in links:
                    row['n'] += 1
                    row['raw'] += hit[name,a][0] and hit[name,b][0]
                    row['both'] += hit[name,a][1] and hit[name,b][1]
    x.check(next(outputs,None) is None and data[:32]==digest.digest())
    passed = Counter()
    for key,r in cells.items():
        passed['/'.join(key.split('/')[:2])] += enough(r)
    tails.sort()
    info['p95_ns'] = tails[(95*len(tails)-1)//100]
    info['median_low_ns'] = tails[(len(tails)-1)//2]
    x.check(info['call_all']==sum(len(r['calls']) for r in corpus))
    report = dict(info=info, cells=cells, passed=passed, onset=onset, pairs=overlap,
                  totals=totals, reliability=reliability)
    x.save(path.with_suffix('.json'),report)
    print(part,mode,dict(passed),info['call_late'],flush=True)


if __name__=='__main__':
    root = Path(sys.argv[1])
    part = sys.argv[2]
    rows = x.records(root,part)
    pairs = []
    for r in rows:
        labels,_,idx = x.v.truth(r)
        pairs.append(x.v.matches(r,labels,idx))
    del rows
    corpus = x.corpus(root,part)
    for mode in x.MODES:
        evaluate(part,mode,corpus,pairs)
