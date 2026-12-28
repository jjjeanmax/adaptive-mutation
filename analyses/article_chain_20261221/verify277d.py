"""Cross-check raw clock units, labels and pair swaps without scorer imports."""
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib
from base64 import b64decode
from verify277c import (runs,BASE,read,PATHS,OLD,archive,require,labels,clocks,deadlines,
                        masks,MASKS,FULL,MODES,Recount,count)

LOCK='e9c91e6a80fe88fa9b562289839fceeb5d139ee655d87d275250f8fb8a07766a'
LAST='ced38dbbe06faae86bb49b76259a52d1a528f879022d87f4a346a068cb0a75a5'


def pair_masks(reference, histories):
    """Report each matching pair once, retaining the joint mask under each loss."""
    counts = {}
    for i, truth in enumerate(histories):
        by_read = defaultdict(lambda: [[], []])
        for pos, (_, _, key, incident) in enumerate(truth):
            if key and key[0] == 3:
                by_read[key][int(incident)].append(pos)
        for normal, incident in by_read.values():
            if not (normal and incident):
                continue
            require(len(normal) == len(incident) == 1)
            a, b = normal[0], incident[0]
            hist = Counter()
            for mode in MODES:
                series = masks(reference[f'{i}/{mode}'], len(truth))
                hist[series[a], series[b]] += 1
            counts[i, a, b] = dict(hist)
    return counts


def audit(root):
    doc=json.loads(read('score277d.json'))
    source=[archive(name)['runs'] for name in (*OLD,'273b','276b')]
    extra,recent=archive('272c')['controls'],archive('276c')['runs']
    require(doc['old']['seal']==doc['new']['seal']==LOCK)
    raw=read('records277d.zb64')
    require(sha256(raw).hexdigest()==LOCK)
    data=json.loads(zlib.decompress(b64decode(raw.strip(),validate=True)))
    require(data['clock_unit_ns']==100 and data['corporate'] is data['original_delivery'] is None)
    inputs=data['runs']
    previous=[runs('records276d.zb64',BASE),runs('records277c.zb64',LAST)]
    original=read('forecasts274d.json')
    require(sha256(original).hexdigest()==MASKS)
    reference=json.loads(original)['records']
    both={path:Recount() for path in PATHS}
    changes=defaultdict(Counter)
    full=[]
    histories = list(labels(root))
    for i,truth in enumerate(histories):
        if len(set(y[0] for y in truth))!=6:
            continue
        full.append(i)
        limits=deadlines(i,len(truth),source,extra,recent)
        common=list(limits)
        blocks={}
        for m in MODES:
            tag=f'{i}/{m}'
            expected=masks(reference[tag],len(truth))
            events={p:clocks(inputs[p].pop(tag),expected) for p in PATHS}
            preceding=[clocks(source_runs.pop(tag),expected) for source_runs in previous]
            local=[]
            for limit,a,b,x,y in zip(limits,*events.values(),*preceding,strict=True):
                require(a[:4]==b[:4])
                local.append(min(limit,min(a[:4]),min(x[:4]),min(y[:4])))
            common=list(map(min,common,local))
            blocks[m]=events,local
        for m,(rows,local) in blocks.items():
            # Capture alternated the single and burst masks for each offset.
            # Odd indices are single, even indices are burst or clean.
            seq=int(m.startswith('both_single/'))
            for p in PATHS:
                both[p].step(i,m,rows[p],truth,local,common)
            for pos,((y,first,*_),bound,cap) in enumerate(zip(truth,local,common,strict=True)):
                x,z=[count(rows[k][pos],y,bound,cap) for k in PATHS]
                for stage in ('strict','common'):
                    a,b=x[stage],z[stage]
                    for k in ('all','first' if first else 'later',f'q{y}',
                              'new_first' if (i+seq+pos+1)%2 else 'old_first'):
                        changes[stage+'/'+k].update(n=1,old=a,new=b,gain=int(b>a),loss=int(b<a))
    require(tuple(full)==FULL and not any(inputs.values()) and not any(previous))
    for p in PATHS:
        both[p].verify(p,doc[p])
    require(dict(changes)==doc['paired'])
    # Retrospective diagnosis only. Positions and runs are zero-based.
    pairs = pair_masks(reference, histories)
    require(pairs == {
        (3, 408, 417): {(1, 8): 46, (63, 8): 3},
        (4, 163, 191): {(1, 25): 46, (63, 25): 3},
        (5, 162, 191): {(1, 25): 49},
    })
    print('Independent recount verified 113239 pairs, both orders, clocks, firsts, q0/q3 and phase gates')


if __name__=='__main__':
    require(len(sys.argv)==2)
    audit(Path(sys.argv[1]))
