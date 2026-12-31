"""Join the sealed observations to the intended artificial use and audit outputs."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture414 import FINAL, ARMS, require, digest

WINDOW = 250_000_000


def oracle(kind,x):
    return [('check',int(len(set(x[:3]))==1)),('inventory',x[:2]),
            ('compare',int(x[3]>=x[2])),('edge',x[1:5:3]),
            ('other_queue',sum([x[0],x[0],x[5]])),('object',x[4:8])][kind]


def metric(a,slot,q,reading,control,mode):
    f = reading
    bound = True
    if mode=='anonymous':
        union = f['prediction'][0] | f['prediction'][1]
        bound = not f['prediction'][1-slot]
        owner = bool(f['prediction'][slot])
        start = f['issued']
    elif mode in ('plain','mask','intake'):
        union = f['plain'] if mode=='plain' else f['mask']
        start = f['checked'] if mode=='intake' else f['issued']
        owner = True
    elif mode in ('one','mechanism','safe'):
        union = f['extra'][dict(one=0,mechanism=2,safe=3)[mode]]
        start = f['extra'][4]
        owner = True
    else:
        raise ValueError(mode)
    require(0<union<64 and 0<=start<=f['read']<f['elapsed'])
    exact = bound and owner and union==1<<q
    own = start<min(WINDOW,f['read'],f['elapsed'])
    cutoff = min(WINDOW,f['read'],control['read'],f['elapsed'])
    hits = dict(n=1,exact=int(exact),excluded=int(not union&(1<<q)),
                wrong_lane=int(not owner),unique=int(bound and owner),
                own=int(exact and own),strict=int(exact and start<cutoff),
                plus50=int(exact and start+50000<cutoff),room=int(start<cutoff))
    for group in a:
        group.update(hits)
    return hits


def score(rows,labels):
    ref = json.loads((HERE/'seal414.json').read_bytes())
    require(ref['observations']==digest(rows) and ref['label_hash']==digest(labels))
    require(len(rows)==len(labels)==180 and ref['calls']==sum(r['calls']*6 for r in rows))
    stats = defaultdict(lambda:defaultdict(Counter))
    end = defaultdict(Counter)
    endphase = Counter()
    pairs = defaultdict(lambda:defaultdict(Counter))
    stamps = defaultdict(list)
    for r,(side,stage) in zip(rows,labels,strict=True):
        kind = r['kind']
        require(stage in range(1,6) and r['op']==FINAL[stage])
        require((r['series'][0]==r['series'][1])==(kind!='different'))
        for arm in ARMS:
            stats['overlap'][arm].update(n=1,overlap=int(r['runs'][arm][0]['overlap']))
        x = r['data']
        decisions = defaultdict(list)
        for i in (0,1):
            q = stage if i==side else 0
            task = stage if q or kind=='shared' else 0
            expected = oracle(task,x)
            for name in ARMS:
                require(r['runs'][name][i]['result']==[expected])
            suffix = 'q'+str(q)
            keys = ('all',kind,suffix,kind+'_'+suffix,'branch'+str(r['branch']),
                    'parallel' if r['concurrent'] else 'serial')
            control = r['runs']['raw'][i]
            for arm,methods in [('anonymous',['anonymous']),('bound',['plain','mask','intake']),
                                ('loss_anonymous',['anonymous']),('loss_bound',['mask','intake']),
                                ('probe',['one','mechanism','safe'])]:
                result = r['runs'][arm][i]
                for mode in methods:
                    tag = ('loss_' if arm.startswith('loss') else '')+mode
                    h = metric([stats[k][tag] for k in keys],i,q,result,control,mode)
                    decisions[tag].append(h)
            p = r['runs']['probe'][i]['extra']
            stats['use']['mechanism'].update(n=1,exact=int(p[2]==1<<task),
                    excluded=int(not p[2]&(1<<task)))
            stamps['probe'].append(p[4])
            a = r['runs']['bound'][i]
            stamps['read_control'].append(control['read'])
            stamps['intake'].append(a['checked'])
            stamps['publication'].append(a['issued'])
            resumed = a['resumed']
            where = 'continued' if resumed is not None else 'ended'
            if resumed is not None:
                require(resumed>WINDOW and a['closed']>=resumed)
            else:
                require(a['closed']>=a['exit'])
            endphase[where] += 1
            for field in ('root','closed'):
                delay = a[field]
                # A child still active counts as continuation. For a real
                # finish, the deadline starts when the owner actually exits.
                if resumed is None:
                    hits = dict(n=1,late=int(delay-a['exit']>=WINDOW),
                                ontime=int(0<=delay-a['exit']<WINDOW))
                    stamps[field+'_after_exit'].append(delay-a['exit'])
                else:
                    hits = dict(n=1,false=int(delay<resumed),
                                premature250=int(delay<WINDOW))
                end[where+'_'+field].update(hits)
                end[where+'_'+field+('_child' if r['delegated'] else '_direct')].update(hits)
        for tag,(a,b) in decisions.items():
            for section in ('all',kind):
                pairs[section][tag].update(n=1,exact=a['exact']*b['exact'],
                          strict=a['strict']*b['strict'],plus50=a['plus50']*b['plus50'],
                          excluded=int(a['excluded'] or b['excluded']))
    require(endphase=={'ended':180,'continued':180})
    def quantile(data):
        v = sorted(data)
        return dict(n=len(v),median_low=v[(len(v)-1)//2],p95=v[(95*len(v)-1)//100],high=v[-1])
    return dict(stats, pairs=pairs,end=end,timing_ns={k:quantile(v) for k,v in stamps.items()},
                calls=ref['calls'],seal=ref['observations'])
