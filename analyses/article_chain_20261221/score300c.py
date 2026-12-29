"""Independent arithmetic and time checks. Does not execute a measured workload."""
from collections import Counter, defaultdict
from statistics import median
import json
import sys
import receive300c as u
from receive300c import check,HERE

DEST = HERE/'scores300c.json'
VOID = 'unknown'


def verify(r):
    early = r['early']
    mode = r['mode']
    normal = mode=='complete'
    stale = mode=='switch'
    changed = normal or stale
    kind = r['kind']
    b = r['block']
    order = b%2
    eq = mode=='equal'
    check(r['actual']==order)
    check(r['sum']==9*b+30+r['size']*(2*b+4+(0 if eq else b%7+1))+2*b+7+6*order)
    check(sorted(j for j,*_ in r['copies'])==[0,1,2,3])
    for j,x,value,at in r['copies']:
        flip = ((kind in ('joint','queue') and j in (1,3))
                or (kind in ('joint','direct') and j in (2,3))) and not eq
        check(x==order^flip and value==2*b+7+6*x)
        check(r['replica']<=at<=r['posted'] and at<=r['observed'])
    check(0<=r['sent']<=r['first']<=r['newver']<=r['ready']<=r['used']<=r['queued'])
    check(0<=r['observed']<=r['reply']<=r['arrival'])
    check(r['choice']==(kind if changed else VOID))
    t = r['checked']
    if t is not None:
        check(r['arrival']<=t)
        if early:
            check(r['first']<=r['arrival']<=t<=r['newver'])
        else:
            check(r['ready']<=r['arrival']<=t<=r['used'])
    else:
        check(r['queued']<=r['arrival'])
    check(r['accepted']==(kind if t is not None and (normal or (early and stale)) else VOID))
    check(r['final']==(kind if t is not None and normal else VOID))
    deadline = min(r['gap1'],r['gap2'],r['queued'],250000000)
    good = r['final']!=VOID and r['used']<min(r['queued'],250000000)
    return dict(n=1,delivered=t is not None,raw_valid=r['accepted']!=VOID,
                withdrew=r['accepted']!=VOID and r['final']==VOID,
                stale_before=stale and r['reply']<r['newver'],final=r['final']!=VOID,
                wrong_final=r['final']!=VOID and (not normal or r['final']!=kind),
                unknown=r['final']==VOID,timely=good,strict=good and t<deadline,
                strict_final=good and r['used']<deadline)


def score():
    data = defaultdict(Counter)
    pairs = defaultdict(dict)
    paired = defaultdict(Counter)
    times = defaultdict(lambda:defaultdict(list))
    for raw,job in zip(u.read(),u.schedule(False),strict=True):
        check(raw[:6]==[*job[:5],job[-1]])
        r = dict(zip(u.COLUMNS,raw,strict=True))
        record = verify(r)
        label = f"{r['mode']}/{r['size']}"
        name = label+('/first' if r['early'] else '/end')
        for tag in (name,name+'/'+r['kind']):
            data[tag].update(record)
        for t in ('arrival','reply','checked','used','queued'):
            if r[t] is not None:
                times[name][t].append(r[t])
        times[name]['control'].append(min(r['gap1'],r['gap2']))
        p = pairs[label,r['block'],r['kind']]
        check(r['early'] not in p)
        p[r['early']] = record
    check(len(pairs)==1280)
    for (tag,_,_),x in pairs.items():
        check(set(x)=={0,1})
        for key in ('timely','strict','strict_final'):
            field = ('both','lost','gained','neither')[
                int(not x[1][key])+2*int(not x[0][key])]
            paired[tag+'/'+key][field]+=1
    return dict(stats=data,pairs=paired,medians_ns={k:{s:median(z) for s,z in v.items()}
                                                   for k,v in times.items()},
                inputs=u.pins(),packet=u.sha256(u.DEST.read_bytes().strip()).hexdigest())


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    doc = score()
    if sys.argv[1:]:
        with DEST.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    check(json.loads(DEST.read_bytes())==doc)
    for k,t in doc['stats'].items():
        if k.count('/')==2 and k.startswith(('complete','switch')):
            print(k,*[t[x] for x in ('delivered','withdrew','wrong_final','timely','strict','strict_final')])
    print(doc['pairs']['complete/262144/strict'])
