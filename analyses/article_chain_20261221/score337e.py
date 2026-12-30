"""Event, transition and role-shift counts. No feedback into history."""
from pathlib import Path
from collections import Counter, defaultdict
from bisect import bisect_right
from concurrent.futures import ProcessPoolExecutor
import json
import os
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337e as s
from capture337e import D, cap, check, digest, MODES
from score334 import metadata
from check337 import SOURCE,own


def tabulate(dst,rec,labels,roles,full,test,epochs):
    base = cap.unpack(rec['chain'])
    hit = set(rec['hits'])
    masks = {}
    for method in MODES:
        values = cap.unpack(rec[method])
        masks[method] = values
        check(len(base)==len(values)==len(labels)==len(roles))
        t = dst[method]
        last = {}
        resets = set(rec["resets"][method])
        units = defaultdict(Counter)
        for j,(m,v,q,role) in enumerate(zip(base,values,labels,roles,strict=True)):
            bit = 1<<q
            if j in resets:
                prior = last[role]
                t['resets'].update(n=1,legit=role=='legit',agent=role=='agent',
                    across=role=='agent' and epochs[j]!=epochs[prior],
                    same=role=='agent' and epochs[j]==epochs[prior] and epochs[j]>0,
                    no_record=role=='agent' and epochs[j]==0)
            last[role]=j
            units[q].update(n=1,correct=v==bit,excluded=not v&bit)
            for k in ('events','q'+str(q),role,role+'_q'+str(q)):
                t[k].update(n=1,correct=v==bit,excluded=not v&bit,
                            gained=m!=bit==v,lost=m==bit!=v,
                            new=bool(bit&m and not bit&v))
            if j in hit:
                t['pattern_'+role].update(n=1,correct=v==bit,excluded=not v&bit,
                    changed=m!=v,conditional_q0_excluded=not v&1,
                    conditional_q1_correct=v==2)
        if full:
            check(len(units)==6)
            ok = all(v['correct']*5>=4*v['n'] and v['excluded']*20<=v['n']
                     for v in units.values())
            t['records'].update(full=1,passed=ok,test=test,test_passed=test and ok)
    return masks


def legacy(name):
    rows = json.loads(s.F.read_bytes())[name]
    out = {k:defaultdict(Counter) for k in MODES}
    for j,r in enumerate(own.runs(SOURCE,name)):
        direct = own.direct(r)
        ownership = own.compatibility(direct,r['clients'])
        stop = r['observation_end_s']
        truth = r['truth']
        times = [v['time_s'] for v in truth]+[stop]
        labels,roles,epochs = [],[],[]
        pending=0
        per = defaultdict(list)
        for i,e in sorted(direct.items(),key=lambda x:(x[1]['received_s'],x[0])):
            at = e['received_s']
            role,when = ownership[i]
            if at>=stop or role not in own.ACTORS:
                continue
            k = bisect_right(times,at)-1
            q = truth[k]['state'] if role=='agent' else 0
            if role=='agent':
                pending=max(pending,when)
                per[k].append((len(labels),at,pending))
            labels.append(q)
            roles.append(role)
            epochs.append(sum(t["started_s"]<=at for t in r.get("episodes",[])))
        full = len(set(labels))==6
        masks = tabulate(out,rows[str(j)],labels,roles,full,
                         r['split'] in ('test','held_out_test'),epochs)
        for k,entry in enumerate(truth):
            q = entry['state']
            if k==0 or times[k]>=stop or q==truth[k-1]['state']:
                continue
            end = min(times[k+1],times[k]+0.250,stop)
            for mode in MODES:
                mask = masks[mode]
                segment = per[k]
                first = bool(segment and segment[0][2]<end and mask[segment[0][0]]==1<<q)
                eligible = any(v<end and mask[idx]==1<<q for idx,_,v in segment)
                early = any(t<end and mask[idx]==1<<q for idx,t,_ in segment)
                for group in ('all','full') if full else ('all',):
                    out[mode][group+'_q'+str(q)].update(n=1,first=first,
                                      eligible=eligible,early=early)
    return name,out


def main():
    seal = json.loads(s.SEAL.read_bytes())
    check(digest(s.F)==seal['forecasts'] and seal['code']==s.pins())
    os.environ.update(TEMP=str(D),TMP=str(D),TMPDIR=str(D))
    with ProcessPoolExecutor(max_workers=3) as pool:
        report = dict(pool.map(legacy,sorted(own.ARCHIVES)))
    total = {k:defaultdict(Counter) for k in MODES}
    for sub in report.values():
        for k,group in sub.items():
            for field,t in group.items():
                total[k][field].update(t)
    earlier = json.loads((HERE/'audit337.json').read_bytes())['timing']
    for group in ('all','full'):
        for q in range(6):
            ref = earlier[group+'/q'+str(q)]
            vals = total['chain'][group+'_q'+str(q)]
            check(ref['first_available']==vals['first'] and ref['eligible']==vals['eligible']
                  and ref['n']==vals['n'] and ref['early']==vals['early'])
    report['older']=total
    current = json.loads(s.F.read_bytes())['r08b']
    for j,((r,edges,_,views),raw) in enumerate(zip(metadata(s.ROOT),cap.a.ARCH.m.source(s.ROOT),strict=True)):
        epochs = [sum(t['started_s']<=e['received_s'] for t in raw['episodes']) for e in raw['events'] if cap.p.direct(e) and e['received_s']<raw['observation_end_s']]
        check(len(epochs)==len(r))
        roles = [v[2] for v in r]
        for key,labels in views.items():
            dst = report.setdefault(key,{k:defaultdict(Counter) for k in MODES})
            masks = tabulate(dst,current[str(j)],labels,roles,j in cap.FULL,False,epochs)
            for k,m in masks.items():
                for q,u,v,_ in edges:
                    if q==3:
                        dst[k]['pairs'].update(n=1,correct=m[u]==1 and m[v]==8)
    target=HERE/'results337e.json'
    if sys.argv[1:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(report,indent=2,sort_keys=True)+'\n')
    check(report==json.loads(target.read_bytes()))
    print('337e verified')


if __name__=='__main__':
    main()
