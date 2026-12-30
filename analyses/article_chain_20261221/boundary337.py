"""Falsification test for 337C. Boundaries are a scoring-side oracle only.

All cross-episode and gap tests are retrospective diagnostics, not signals
available to a deployed estimator. Do not select one of several compatible
roles for ambiguous requests or call their assigned phase known.
"""
from pathlib import Path
from collections import Counter, defaultdict
from bisect import bisect_left,bisect_right
from concurrent.futures import ProcessPoolExecutor
import json
import os
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337c as s
from capture337c import cap, check, digest, D
from check337 import SOURCE, own

MODES = ('original','episode','uncertain','both')


def episode(r,t):
    starts = [u['started_s'] for u in r.get('episodes',[])]
    return bisect_right(starts,t)


def candidate(frames,factory):
    """Use only the surviving stream. Reset both hypotheses at the same indices."""
    out = {}
    for frame,indices in frames:
        engines = None
        for obs,(index,start) in zip(frame,indices,strict=True):
            if start or engines is None:
                engines = factory()
            mask = s.z.predict(engines,obs)
            out[index] = (engines.original,mask)
    return out


def archive(name):
    sealed = json.loads(s.F.read_bytes())[name]
    factory = s.models()['prior']
    stats = defaultdict(Counter)
    for j,r in enumerate(own.runs(SOURCE,name)):
        direct = own.direct(r)
        owners = own.compatibility(direct,r['clients'])
        truth = r['truth']
        times = [u['time_s'] for u in truth]+[r['observation_end_s']]
        per = defaultdict(list)
        items = []
        holes = []
        previous = 0
        for i,e in sorted(direct.items(),key=lambda x:(x[1]['received_s'],x[0])):
            t = e['received_s']
            if t>=times[-1]:
                continue
            actor,u = owners[i]
            if actor not in own.ACTORS:
                holes.append(t)
                continue
            k = bisect_right(times,t)-1
            q = truth[k]['state'] if actor=='agent' else 0
            ep = episode(r,t) if actor=='agent' else 0
            if actor=='agent':
                previous=max(previous,u)
                per[k].append((len(items),previous))
            fields = (e['target'],e['method'],None,e['path'],e['status'],actor,q,t)
            items.append((fields,ep,len(holes)))
        full = len({v[0][6] for v in items})==6
        if not full:
            continue
        stats['population'].update(records=1,unknown=len(holes),accepted=len(items),
                with_unknown=bool(holes),marked='episodes' in r)
        rec = sealed[str(j)]
        chain,prior,shape = [cap.unpack(rec[k]) for k in ('chain','prior','shape')]
        check(len(items)==len(chain) and prior==shape)
        for mode in MODES:
            frames = []
            for actor in own.ACTORS:
                indices = []
                reads = []
                eid = lost = None
                for idx,(row,ep,gap) in enumerate(items):
                    if row[5]!=actor:
                        continue
                    reset = ((mode in ('episode','both') and ep!=eid)
                             or (mode in ('uncertain','both') and lost!=gap))
                    if mode=='original' and chain[idx]!=prior[idx]:
                        first = indices[-2][0]
                        check(actor=='agent' and row[6]==1 and prior[idx]==2)
                        other = items[first]
                        stats['changes'].update(n=1,cross_episode=ep!=other[1],
                            gap=gap!=other[2],previous_q5=other[0][6]==5)
                    eid,lost = ep,gap
                    reads.append(row)
                    indices.append((idx,reset))
                frames.append((s.z.c.old_events(reads),indices))
            out = candidate(frames,factory)
            check(len(out)==len(items))
            if mode=='original':
                check(all(out[k]==(a,b) for k,(a,b) in enumerate(zip(chain,prior,strict=True))))
            for variant,tag in enumerate(('chain','prior')):
                key = mode+'/'+tag
                table = defaultdict(Counter)
                for idx,(row,_,_) in enumerate(items):
                    v = out[idx][variant]
                    q = row[6]
                    table[q].update(n=1,ok=v==1<<q,ex=not v&1<<q)
                stats[key].update(records=1,passed=all(5*x['ok']>=4*x['n']
                    and 20*x['ex']<=x['n'] for x in table.values()),
                    changed=sum(a!=b for a,b in out.values()))
                for row in table.values():
                    stats[key].update(row)
                for k,entry in enumerate(truth):
                    if (k==0 or times[k]>=times[-1] or entry['state']!=1
                            or entry['state']==truth[k-1]['state']):
                        continue
                    end=min(times[k+1],times[k]+0.250,times[-1])
                    before = [(i,u) for i,u in per[k] if u<end]
                    first = bool(before and out[before[0][0]][variant]==2)
                    any_ok = any(out[i][variant]==2 for i,u in before)
                    # For a lower bound, a possible earlier ambiguous call invalidates
                    # the claim that the first retained call was truly the first.
                    p = bisect_left(holes,times[k])
                    seen = bool(before and p<len(holes) and holes[p]<items[before[0][0]][0][7])
                    stats[key].update(transitions=1,first=first,any_ok=any_ok,
                                uncertain_first=seen,conservative_first=first and not seen)
    return name,stats


def current(rows):
    results = Counter()
    for i,r in enumerate(cap.a.ARCH.m.source(s.ROOT)):
        direct = [e for e in r['events'] if cap.p.direct(e)
                  and e['received_s']<r['observation_end_s']]
        actors = {v['actual_response_binding']['request_id']:v['actor'] for v in r['clients']}
        rec = rows[str(i)]
        chain,prior,shape = [cap.unpack(rec[k]) for k in ('chain','prior','shape')]
        check(len(direct)==len(chain) and prior==shape)
        seen = defaultdict(list)
        for idx,e in enumerate(direct):
            who = actors[e['request_id']]
            t = e['received_s']
            if chain[idx]!=prior[idx]:
                check(who=='agent' and len(seen[who])>=2)
                results.update(n=1,cross_episode=episode(r,t)!=episode(r,seen[who][-2]))
            seen[who].append(t)
    return results


def main():
    seal = json.loads(s.SEAL.read_bytes())
    check(s.pins()==seal['code'] and digest(s.F)==seal['forecasts'])
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    with ProcessPoolExecutor(max_workers=3) as pool:
        report = dict(pool.map(archive,sorted(own.ARCHIVES)))
    total = defaultdict(Counter)
    for result in report.values():
        for k,t in result.items():
            total[k].update(t)
    report['total'] = total
    report['r08b'] = current(json.loads(s.F.read_bytes())['r08b'])
    target = HERE/'boundary337.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))
    print(total['changes'],report['r08b'])


if __name__=='__main__':
    main()
