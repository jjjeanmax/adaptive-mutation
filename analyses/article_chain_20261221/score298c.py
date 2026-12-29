"""Read the sealed forecasts before attaching labels. No new inferences."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture298c as c
from capture298c import cap, check, HERE, b, d
from score294 import metadata

OUT = HERE/'scores298c.json'
NAMES = c.rule.Views._fields
PIN = 'd529c73824b6a56a9469e5c693bb2ef3e58b13c7833abbef08fbcb6f8986f78f'


def counts(rows, q=0):
    out = {m:Counter() for m in NAMES}
    for v in rows:
        for name, mask in zip(NAMES,v,strict=True):
            cap.prior.record(out[name],q,v[0],mask)
    return out


def checks(data):
    cases = list(b.cases())
    out = {}
    for mode in b.MODES:
        rows = data['control'][mode]
        pairs = list(zip(cases,rows,strict=True))
        tail = [v[p[0].rindex('A')] for p,v in pairs]
        out[mode] = dict(last=counts(tail),alternative_truth=counts(tail,3),
                         all=counts(r for v in rows for r in v),
                         by_step={str(t):counts(v[o.rindex('A')] for (o,k,s),v in pairs
                                                   if t==s) for t in d.STEPS})
    extra = data['pauses']
    check(len(extra)==48)
    out['pauses'] = dict(last=counts(v[-1] for v in extra.values()),
                         all=counts(r for v in extra.values() for r in v),
                         alternative_truth=counts([v[-1] for v in extra.values()],3),
                         by_step={str(t):counts(v[-1] for key,v in extra.items()
                                                if int(key.split('/')[1])==t)
                                  for t in (1,125,250,251)})
    return out


def study(root):
    check(cap.a.c.digest(c.DEST)==PIN)
    data = json.loads(c.DEST.read_bytes())
    check(data['pins']==c.pins() and tuple(data['arms'])==NAMES)
    base = json.loads(cap.DEST.read_bytes())
    recs = list(metadata(root))
    result, totals, phase, changed = {}, defaultdict(Counter), {}, Counter()
    for mode in cap.MODES:
        seqs = []
        for i,rec in enumerate(recs):
            key = f'{i}/{mode}'
            seq = c.unpack(data['archive'].pop(key))
            other = cap.unpack(base['archive'].pop(key))
            for j,(row,earlier) in enumerate(zip(seq,other,strict=True)):
                prior,opened,partial,forced = row
                check(prior==earlier[0])
                check(row==c.rule.compare(prior,prior!=opened,prior!=partial))
                if prior!=partial:
                    changed[f'{i}/{j}/partial']+=1
                if prior!=opened:
                    changed[f'{i}/{j}/opened']+=1
            seqs.append(seq)
        for view in d.PROTOCOL.VIEWS:
            table = defaultdict(Counter)
            strata = {name:[Counter() for _ in range(6)] for name in NAMES}
            for (refs,pairs,first,labels),seq in zip(recs,seqs,strict=True):
                groups = {name:[Counter() for _ in range(6)] for name in NAMES}
                for row,q in zip(seq,labels[view],strict=True):
                    for name,v in zip(NAMES,row,strict=True):
                        cap.prior.record(groups[name][q],q,row[0],v)
                for k,name in enumerate(NAMES):
                    six = groups[name]
                    if all(s['n'] for s in six):
                        table[name].update(full=1,passed=cap.prior.passes(six))
                    for q,t in enumerate(six):
                        table[name].update(t)
                        strata[name][q].update(t)
                    for q,x,y,_ in pairs:
                        if q==3:
                            table[name].update(pairs03=1,correct03=int(seq[x][k]==1 and seq[y][k]==8))
            key = mode+'/'+view
            for name in NAMES:
                totals[name+'/'+view].update(table[name])
                if name+'/'+view not in phase:
                    phase[name+'/'+view]=[Counter() for _ in range(6)]
                for t,r in zip(phase[name+'/'+view],strata[name],strict=True):
                    t.update(r)
            result[key] = dict(stats=table,by_phase=strata)
    check(not base['archive'] and not data['archive'])
    for s in totals.values():
        check(s['n']==298312 and s['full']==196)
    return dict(control=checks(data),totals=totals,phase=phase,conditions=result,
                changed=changed,stopped=data['stopped'],forecast=PIN,delivery=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = study(Path(sys.argv[1]))
    print(cap.verify_or_write(OUT,doc,len(sys.argv)==3))
    print('stopped',len(doc['stopped']))
    for k,t in doc['totals'].items():
        print(k,*(t[v] for v in ('correct','excluded','changed','lost','passed','correct03')))
