"""Passive prefix encoding. No runtime identifiers or outcomes reach a reader."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture482a import material, require, commit, seal_digest, load, sources, early
from capture481a import join
from phase_prefix483 import PrefixBit, RULES


def fit():
    lines = [line for key,line in sources()]
    require(len(lines)==144 and sum(map(len,lines))==37936)
    return PrefixBit(lines)


def trace(m,line):
    older = last = ''
    results = bytearray()
    for i,(op,k) in enumerate(line):
        bit = m.send(older,last,k) if last else None
        row = (*m.frequencies(older,last,k,op),m.receive(last,op,bit),
               m.transition(last,op,bit),m.receive(last,op,bit,binary=True))
        require(len(row)==len(RULES) and all(0<u<64 for u in row))
        results.extend([0 if bit is None else 1+bit,*row])
        older,last = last,op
    return results.hex()


def capture(smoke):
    m = fit()
    records,pins = [],[]
    for src,public,raw,stop in material(smoke):
        pred = [trace(m,line) for line in public]
        pins.append(seal_digest((src,public,pred)))
        records.append((src,public,raw,zlib.compress(json.dumps(pred).encode())))
    require(len(pins)==(3 if smoke else 324))
    table = {k:[len(r),n,sum(r.values())] for k,(r,n) in sorted(m.rows.items())}
    return records,pins,table


def collisions(public,labels):
    # Reproduce 482B selection, return indices to use actual older contexts.
    seen = set()
    prior = defaultdict(dict)
    left,right = public
    j = 0
    def key(seq,i):
        return seq[i-1][0],seq[i][0]
    for i,((_,k),(t,q)) in enumerate(zip(right,labels[1],strict=True)):
        while j<len(left) and labels[0][j][0]<t:
            if j and left[j][1] is not None:
                prior[key(left,j)][left[j][1]] = j
            j += 1
        if not (i and q and k is not None):
            continue
        for kind in ('same','different'):
            if (q,kind) in seen:
                continue
            p = max((x for a,x in prior[key(right,i)].items()
                     if (a==k)==(kind=='same')),default=None)
            if p is not None:
                seen.add((q,kind))
                yield kind,q,p,i


def score(records,pins):
    rows,changes,details,packets = (defaultdict(Counter) for _ in range(4))
    width = len(RULES)+1
    for (src,public,raw,packed),pin in zip(records,pins,strict=True):
        pred = json.loads(zlib.decompress(packed))
        require(seal_digest((src,public,pred))==pin)
        data = [bytes.fromhex(x) for x in pred]

        def take(side,i):
            return data[side][i*width:(i+1)*width]

        def record(view,q,r,l=None):
            results = {}
            for j,name in enumerate(RULES,1):
                key = f'{src}/{view}/{name}/q{q}'
                if r is None:
                    rows[key].update(n=1,empty=1)
                    continue
                a,b = r[j],1 if l is None else l[j]
                h = int(a==1<<q and b==1)
                e = int(not (a & (1<<q) and b&1))
                results[name] = h,e
                rows[key].update(n=1,h=h,e=e)
            if r is not None:
                for method,ref in (('bit','code'),('bit','older'),('phase','bit'),
                                   ('bit','full'),('counts','bit')):
                    h,e = results[method]
                    a,b = results[ref]
                    changes[f'{src}/{view}/{method}-{ref}/q{q}'].update(
                        n=1,gain=int(h>a),loss=int(h<a),fixed=int(e<b),harm=int(e>b))

        for side,labels in enumerate(raw[1]):
            for i,(_,q) in enumerate(labels):
                z = take(side,i)
                op,k = public[side][i]
                packets[src].update(n=1,first=int(not i),gap=int(i>0 and k is None),
                                  unknown=int(k is not None and z[0]==0),sent=int(bool(z[0])))
                record('all',q,z)
                if i and public[side][i-1][0]=='O' and op=='C':
                    record('oc',q,z)
        for q,i in early(raw):
            record('entry',q,None if i is None else take(1,i))
        if src!='r06':
            continue
        lines = [''.join(o for o,k in seq) for seq in public]
        for q,i,kind,k in join(lines,raw)[0]:
            if kind=='prior':
                record('pair',q,take(1,i),take(0,k))
        for kind,q,p,i in collisions(public,raw[1]):
            a,b = take(0,p),take(1,i)
            older = lines[0][max(0,p-2):p-1]==lines[1][max(0,i-2):i-1]
            details[f'{kind}/q{q}'].update(n=1,equal=int(older),same_bit=int(a[0]==b[0]),
                 missing=int(not (a[0] and b[0])),same_input=int(older and kind=='same'))
            record(kind,q,b,a)
            if older and kind=='same':
                require(a==b)
    return dict(rows=rows,changes=changes,details=details,packets=packets)


def audit(d):
    require(d['seal']['rules']==list(RULES) and d['seal']['blocks']==324)
    old = load('results482b.json')['paired']
    for k,r in d['rows'].items():
        src,view,method,q = k.split('/')
        require(r.get('h',0)+r.get('e',0)+r.get('empty',0)<=r['n'])
        if view in ('same','different','pair'):
            name = 'full' if view=='pair' else view
            require(r['n']==old[f'{name}/base/{q}']['n'])
        if view=='same' and method=='code':
            require(not r['h'])
    for k,item in d['changes'].items():
        src,view,compare,q = k.split('/')
        a,b = [d['rows'][f'{src}/{view}/{r}/{q}'] for r in compare.split('-')]
        require(a['h']-b['h']==item['gain']-item['loss'] and
                a['e']-b['e']==item['harm']-item['fixed'])


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results483.json'
    name = 'seal483.json'
    mode = sys.argv[1]
    create,smoke = mode=='--collect',mode=='--smoke'
    if mode=='--audit':
        audit(load(result.name))
        return
    if create:
        require(not result.exists() and not (HERE/name).exists())
    records,pins,table = capture(smoke)
    if smoke:
        score(records,pins)
        print('Technical check',len(pins))
        return
    meta = dict(rules=list(RULES),training=table)
    seal = commit(pins,meta,name) if create else load(name)
    require(seal['observations']==seal_digest(pins) and seal['training']==table)
    doc = dict(seal=seal,**score(records,pins))
    audit(doc)
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(load(result.name)==doc)
    print('483 observations, bit partitions and all measures match')


if __name__=='__main__':
    main()
