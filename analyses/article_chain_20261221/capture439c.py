"""Post-hoc content ablation on the 439 projection. No timing credit."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import random
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture439 import source, CHANNELS, Place, Waiting, setup, require, MODES
from capture438b import digest, load
from phase_revocable_placement439 import Revocable, RULES


def collect():
    rng = random.Random(439)
    kernel,graphs,_ = setup()
    blocks = []
    for name,calls in source():
        flip = rng.randrange(2)
        observer = Revocable(kernel,graphs,CHANNELS)
        shared = object()
        private = [None,None]
        issued = []
        for i,(side,method,op,status) in enumerate(calls,1):
            lane = side^flip
            channel = CHANNELS[lane]
            w = Waiting(channel,i,object())
            selected = private[lane] if op in 'CHJR' else None
            forecasts = observer.issue(method,op,selected,shared,w,Place(i,shared,channel,w))
            issued.append((side,lane,op,selected is not None,forecasts))
            opened = None
            if op in 'GO':
                private[lane] = None
            if op=='O' and status==200:
                opened = private[lane] = object()
                shared = object()
            observer.returned(lane,status,opened,shared,(i-1)%32<4)
        blocks.append(zlib.compress(json.dumps((name,issued),separators=(',',':')).encode(),1))
    return blocks


def summarize(blocks):
    from capture403 import records
    from capture436 import matches
    from score439 import single,merge
    groups = defaultdict(lambda:{m:{arm:Counter() for arm in RULES} for m in MODES})

    def add(tags,values,other=None):
        banks = [groups[tag] for tag in tags]
        for mode,x in enumerate(MODES):
            for j,arm in enumerate(RULES):
                v = values[mode][j]
                if other is not None:
                    v = merge(v,other[mode][j])
                e,_,_,w,f,z = v
                if j==0:
                    base = e,w,f,z
                row = dict(n=1,exact=e,wrong=w,excluded=f,joint_excluded=z,
                           lost=int(e<base[0]),gain=int(e>base[0]),new_wrong=int(w>base[1]),
                           new_excluded=int(f>base[2]),new_joint=int(z>base[3]))
                for bank in banks:
                    bank[x][arm].update(row)

    for b,(archive,key,lines),(name,key2,truth) in zip(blocks,records(),records(True),strict=True):
        src,calls = json.loads(zlib.decompress(b))
        require(src==archive==name and key==key2)
        rows = [[],[]]
        waiting = False
        for side,lane,op,active,forecasts in calls:
            i = len(rows[side])
            require(op==lines[side][i][1])
            q = truth[side][i]
            tags = ['all','q'+str(q),'session' if active else 'without']
            if side:
                if i and truth[side][i-1]!=q:
                    tags += ['change','change_q'+str(q)]
                    waiting = q==4
                if waiting and op=='H':
                    tags.append('first_H')
                    waiting = False
            for base,_,_,_,safe,complete in forecasts:
                require(base[0]|base[1]==safe[0]|safe[1]==complete[0]|complete[1])
            vals = [[single(m,lane,1<<q,0,0) for m in row] for row in forecasts]
            rows[side].append(vals)
            add(tags,vals)
        require(list(map(len,rows))==list(map(len,truth)))
        for i,j in matches(lines):
            if truth[1][j]:
                add(['pair_diff','pair_'+name],rows[0][i],rows[1][j])
    ref = load('results439.json')['groups']
    for label,bank in groups.items():
        for mode,arms in bank.items():
            for arm,x in arms.items():
                if arm in ('agree','placed'):
                    require(all(ref[label][mode][arm][k]==v for k,v in x.items()))
                if arm.startswith('protected'):
                    require(not (x['lost'] or x['new_wrong'] or x['new_joint'] or x['new_excluded']))
    return groups


def main():
    require(sys.argv[1:] in (['--verify'],['--calculate']))
    blocks = collect()
    require(len(blocks)==276)
    from hashlib import sha256
    result = dict(post_hoc=True,blocks=len(blocks),
                  forecasts=digest([sha256(b).hexdigest() for b in blocks]),
                  groups=summarize(blocks))
    file = HERE/'results439c.json'
    if sys.argv[1]=='--verify':
        require(load(file.name)==result)
    else:
        with file.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write('\n')
    print('all reference counts match')
    for arm in RULES:
        print(arm, [[result['groups'][l][m][arm][k] for m in MODES]
                    for l,k in [('pair_diff','exact'),('change_q4','exact'),
                                ('all','new_excluded')]])


if __name__=='__main__':
    main()
