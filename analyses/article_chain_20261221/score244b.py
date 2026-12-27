"""Paired SQLite replay. The actual field is assessed by its preserved outputs."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

import live244b as x
from live244b import HERE, DEST, REPEATS, digest, require, flow

OUT = HERE/'score244b.json'


def effect(base,changed):
    require(type(base) is int and len(changed)==4 and all(type(z) is int for z in changed))
    mask = 0
    for bit,(a,b) in enumerate((changed[:2],changed[2:])):
        require(b-base==base-a)
        if b!=base:
            mask |= 1<<bit
    return mask


def table(values):
    xs = sorted(values)
    n = len(xs)
    return dict(n=n,median2=xs[(n-1)//2]+xs[n//2],p95=xs[(n*95-1)//100],
                minimum=xs[0],maximum=xs[-1])


def coarse(plan):
    return tuple(sorted(Counter((op,a if flow.OPS[op]=='Variable' else 0)
                               for op,a,b,c in plan).items()))


def data_bound(groups):
    hist = defaultdict(Counter)
    for k,target in groups:
        hist[k][target]+=1
    return dict(n=len(groups),groups=len(hist),mixed=sum(len(c)>1 for c in hist.values()),
                max_hits=sum(max(c.values()) for c in hist.values()))


def classify(row):
    # No current fields, perturbations, actual plan or study conditions.
    return flow.predict(row['plan'],row['key'],row['documents'])


def score(data,reps=REPEATS):
    require(data['pins']==x.pins()==json.loads(x.LOCK.read_bytes()))
    counts = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    twins = {}
    groups = defaultdict(list)
    previous = -1
    for entry,r in zip(x.design(reps),data['rows'],strict=True):
        m,a = classify(r)
        require([m,a]==r['answer'] and sha256(x.pack([m,a])).hexdigest()==r['seal'])
        c,d = (r['arms'][k] for k in ('control','flow'))
        require(c['inputs']==d['inputs'] and c['base']==d['base'])
        truth = effect(d['base'],r['changed'])
        key,approved,stamp = r['owner']
        require(key==r['key'] and approved in (1,2))
        agreed = 1 if truth==approved else -1
        i,n,form,fault,source,permission,role = entry
        require((r['block'],r['n'],r['form'],r['fault'],r['source'],approved,r['role'])==entry)
        require(truth==source and d['inputs'][0]==d['inputs'][1])
        require(d['base']==(6 if form else 2)*d['inputs'][0]+7)
        require(x.pack(r['documents'])==x.pack(x.permit(key,permission,fault)))
        require(r['order']==(['control','flow'] if i==0 else ['flow','control']))
        require(previous<stamp)
        last = stamp
        for arm in r['order']:
            p = r['arms'][arm]
            require(last<p['start']<=p['begin']<p['ready']<=p['use']<p['finish'])
            last = p['finish']
        require(last<r['checked'])
        previous = r['checked']
        require(d['start']<=r['prepared']<r['emit']<r['received']<=d['begin'])
        if fault=='lost_plan':
            require(not r['plan'])
        elif fault=='wrong_plan':
            require(r['plan']!=r['actual'])
        else:
            require(r['plan']==r['actual'])
        correct = m==truth
        single = m in (1,2)
        time_ok = r['received']<min(d['use'],d['start']+x.DUE)
        fit = r['received']-d['start']<c['use']-c['start']
        stats = Counter(n=1,correct=int(correct),wrong=int(single and not correct),
                        unknown=int(not single),agreement_right=int(a==agreed),
                        false_permit=int(a==1 and agreed==-1),
                        false_denial=int(a==-1 and agreed==1),agreement_unknown=int(a==0),
                        before_read=int(r['received']<d['begin']),timely=int(time_ok),
                        timely_right=int(correct and time_ok),fits_right=int(correct and fit),
                        both_right=int(correct and a==agreed),agreed=int(agreed==1))
        sections = ('all',fault,'role_'+str(role),'n_'+str(n),'form_'+str(form),
                    'source_'+str(source),fault+'_'+str(n))
        delays = dict(plan=r['prepared']-d['start'],issue=r['emit']-d['start'],
                      read=r['received']-d['start'],control=c['use']-c['start'],
                      use=d['use']-d['start'],extra=(d['use']-d['start'])-(c['use']-c['start']),
                      extra_begin=(d['begin']-d['start'])-(c['begin']-c['start']))
        for k in sections:
            counts[k].update(stats)
            for name,v in delays.items():
                times[k][name].append(v)
        signature = x.pack([r['plan'],key,r['documents']])
        twin_key = entry[:-1]
        twin = (signature,m,a,d['inputs'],d['base'],r['changed'])
        if twin_key in twins:
            require(twins[twin_key]==twin)
        else:
            twins[twin_key]=twin
        groups['role_from_all'].append((signature,role))
        groups['agreement_from_plan'].append((x.pack([r['plan'],key]),agreed))
        groups['agreement_with_owner'].append((signature,agreed))
        groups['mechanism_frequency'].append((coarse(r['plan']),truth))
        if fault=='intact':
            groups['intact_frequency'].append((coarse(r['plan']),truth))
            groups['intact_plan'].append((x.pack([r['plan'],key]),truth))
            groups['intact_agreement_without_owner'].append((x.pack([r['plan'],key]),agreed))
            groups['intact_agreement_with_owner'].append((signature,agreed))
            groups['intact_role_with_owner'].append((signature,role))
    require(len(twins)*2==len(data['rows']))
    return dict(counts=dict(counts),paired_twins=len(twins),
                bounds={k:data_bound(v) for k,v in groups.items()},
                ns={k:{m:table(v) for m,v in times[k].items()}
                    for k in ('all','intact','intact_256','intact_8192','n_256','n_8192')})


def load():
    return json.loads(zlib.decompress(b64decode(DEST.read_bytes())))


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write']))
    summary = dict(archive=digest(DEST),program=digest(Path(__file__)),**score(load()))
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            f.write(json.dumps(summary,indent=2,sort_keys=True)+'\n')
    require(json.loads(OUT.read_bytes())==summary)
    print(summary['counts']['all'],digest(OUT))
