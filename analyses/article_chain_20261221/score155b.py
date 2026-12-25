"""Evaluate the marginal value of equality bits on the paired phase task."""
from collections import Counter, defaultdict
from hashlib import sha256
import sys

import capture155b as b
import score155 as s
from score155 import (a, pack, check, read, save, digest, HERE, unpack, t, record, change)

PIN = '7ec5be2430dc559b9135bff9319203f8e83a8734e73920a60fc74105722f9519'


def summarize():
    check(digest(HERE/'sealed155b.json')==PIN and digest(HERE/'sealed155.json')==s.SEAL)
    model = read('sealed155b')
    prior = read('sealed155')
    check(model['pins']==b.pins() and tuple(model['methods'])==b.VIEWS
          and tuple(model['setups'])==b.SETUPS)
    summary, paired, switches, held = (defaultdict(Counter) for _ in range(4))
    for name in (*a.PILOTS,*a.SERIES):
        sample = 'pilot' if name in a.PILOTS else 'ci'
        part = model['series'][name]
        data = unpack(part['answers'])
        base = unpack(prior['series'][name]['answers'])
        check(part['sha']==sha256(pack(data)).hexdigest() and
              part['events']==prior['series'][name]['events'])
        records = (r for r in a.records(name) if name in a.PILOTS or r['spec']['block']>=20)
        for row, answers, earlier in zip(records,data,base,strict=True):
            groups,stop = a.streams(row)
            _,linked = s.qualify(row,groups)
            labels = row['spec']['case_id']
            events = t.partition(row['decision_observation'])
            previous = {}
            cuts = a.windows(groups,stop)
            for i,(cut,batch,old) in enumerate(zip(cuts,answers,earlier,strict=True)):
                roles = tuple(a.reference(row,k,cut) for k in groups)
                check(all(x[0][0]==y[4] for x,y in zip(batch,old[0],strict=True)))
                times = ['first'] if not i else []
                if i==len(cuts)-1:
                    times.append('last')
                sizes = [tuple(e.size for e in a.prefix(seq,cut)) for seq in groups.values()]
                same = len(set(sizes))==1
                bits = [b.bits(events[k][:len(r)]) for k,r in zip(groups,sizes,strict=True)]
                for setup,views in zip(b.SETUPS,zip(*batch,strict=True),strict=True):
                    for tag,col in zip(b.VIEWS,zip(*views,strict=True),strict=True):
                        head = f'{sample}/{setup}/{tag}'
                        for slot,(q,mask) in enumerate(zip(roles,col,strict=True)):
                            if i:
                                change(switches[head],previous[head,slot],(q,mask))
                            previous[head,slot]=(q,mask)
                            for m in times:
                                key = f'{head}/{m}'
                                record(summary[f'{key}/q{q}'],mask,q)
                                record(summary[f'{key}/all'],mask,q)
                        if len(col)!=2:
                            continue
                        correct = all(mask==1<<q for q,mask in zip(roles,col,strict=True))
                        error = any(not mask&(1<<q) for q,mask in zip(roles,col,strict=True))
                        for m in times:
                            key = f'{head}/{m}'
                            c = paired[key]
                            c.update(n=1,both=int(correct),excluded=int(error),unique=int(linked),
                                     unique_both=int(linked and correct),equal=int(same),
                                     equal_both=int(same and correct),equal_excluded=int(same and error),
                                     inseparable=int(same and bits[0]==bits[1]),
                                     equivalent_both=int(same and bits[0]==bits[1] and correct))
                            if tag=='both' and same and bits[0]==bits[1]:
                                check(col[0]==col[1])
                            if m=='last':
                                held[f'{head}/{labels}'].update(n=1,both=int(correct),excluded=int(error))
    for c in summary.values():
        check(c['n']==c['right']+c['excluded']+c['ambiguous'])
        c['logical'] = c['right']*5>=c['n']*4 and c['excluded']*20<=c['n']
    return dict(seal=PIN,baseline=s.SEAL,groups=summary,pairs=paired,transitions=switches,cases=held)


if __name__=='__main__':
    save('score155b',summarize(),sys.argv[1:])
