"""Passive suppression of conflicting near-simultaneous observations.

Never reassign records, predict intent, consume future slices or infer a
legitimate task from silence. One batch contains only one session epoch.
"""
from collections import defaultdict


def supports(signal, response):
    if signal['source']=='auth':
        return (response['method']=='POST' and response['status'] in (200,401)
                and signal['success']==(response['status']==200))
    return (signal['source']=='flow' and response['status']==200
            and signal['bytes']==response['bytes'])


def links(batch):
    """Triples of claimed owner, availability in ns, and sanitized features."""
    options = defaultdict(list)
    counts = defaultdict(int)
    last = -1
    for _,now,_ in batch:
        if type(now) is not int or now<0 or now<last:
            raise ValueError('inconsistent observation clock')
        last=now
    for i,(_,now,e) in enumerate(batch):
        if e['source'] not in ('auth','flow'):
            continue
        for j in range(i+1,len(batch)):
            _,stamp,x=batch[j]
            if stamp-now>100_000:
                break
            if stamp>now and x['source']=='http' and supports(e,x):
                options[i].append(j)
                counts[j]+=1
    return tuple((i,v[0]) for i,v in options.items() if len(v)==1 and counts[v[0]]==1)


def excluded(batch):
    """Indices to ignore in this slice. No comparison across session boundaries."""
    return frozenset(i for a,b in links(batch) if batch[a][0]!=batch[b][0] for i in (a,b))
