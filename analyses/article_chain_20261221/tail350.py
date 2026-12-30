"""Frozen comparison of two ways to evaluate both masks. No changes to the timeline."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import front350 as h
from front350 import verify
import phase_request_tail as tail

FILE=h.FILE.with_name('tail.z')
OUT=HERE/'tail350.json'
NEW='lab02-350-tail-1'


def pins():
    return dict(front=h.pins(), changes={x.name:sha256(x.read_bytes()).hexdigest() for x in
                (Path(__file__),Path(tail.__file__),HERE/'PLAN350T.md',HERE/'seal350.json')})


def samples():
    items=[]
    for seed,source in ((h.SEED,'old'),(NEW,'new')):
        for family in ('plan','long'):
            plans=[x for key,x in h.source.scenario(seed,family) if key.startswith('nine/')]
            verify(len(plans)==216)
            for i,group in enumerate(plans[:24]):
                for mode in ('full','partial','field','burst'):
                    items.append((source+'/'+family,mode,i,[x for x,_ in group]))
    for i,group in enumerate(h.t.scenarios()):
        for mode in ('compiled','missing','partial'):
            items.append(('replay',mode,i,group))
    Random(1243).shuffle(items)
    return items


def capture():
    verify(FILE.parent.resolve(strict=True).drive.upper()=='G:' and not FILE.exists())
    frozen=pins()
    args=h.t.inputs()
    first=h.f.Front(*args)
    second=tail.Tail(*args)
    rng=Random(353)
    logs=[]
    for family,mode,i,group in samples():
        number=i+100 if family.startswith('new/') else i
        lines=[list(h.view(family,mode,number,k,line)) for k,line in enumerate(group)]
        if rng.randrange(2):
            a,b=h.issue(lines,first),h.issue(lines,second)
        else:
            b,a=h.issue(lines,second),h.issue(lines,first)
        pair=[]
        for x,y in zip(a,b,strict=True):
            counts=[]
            for left,right in zip(x,y,strict=True):
                verify(left[:2]==right[:2])
                counts.append(left+right[2:])
            pair.append(counts)
        logs.append([family,mode,i,pair])
    verify(frozen==pins() and len(logs)==432)
    raw=zlib.compress(json.dumps(dict(pins=frozen,rows=logs),sort_keys=True,separators=(',',':')).encode())
    with FILE.open('xb') as f:
        f.write(raw)
    print(sha256(raw).hexdigest())


def score():
    data=FILE.read_bytes()
    verify(sha256(data).hexdigest()==h.ref.read('seal350t.json')['sha256'])
    rows=json.loads(zlib.decompress(data))
    verify(rows['pins']==pins())
    source=h.FILE.read_bytes()
    verify(sha256(source).hexdigest()==h.ref.read('seal350.json')['sha256'])
    originals={(fam,kind,i):g for fam,kind,i,g in json.loads(zlib.decompress(source))['rows']}
    counts,gates=defaultdict(Counter),defaultdict(Counter)
    clocks=defaultdict(list)
    fixed=samples()
    for (fam,mode,i,group),(tag,kind,j,lines) in zip(fixed,rows['rows'],strict=True):
        verify((tag,kind,j)==(fam,mode,i))
        key=fam+'/'+mode
        local=defaultdict(Counter)
        known=originals.get((fam.split('/')[-1],mode,i)) if not fam.startswith('new/') else None
        for line,(plan,answers) in enumerate(zip(group,lines,strict=True)):
            prev=None
            for pos,((op,status,q),(a,b,x,u,y,v)) in enumerate(zip(plan,answers,strict=True)):
                if known:
                    verify([a,b]==known[line][pos][:2])
                clocks[key+'/front'].append(x+u)
                clocks[key+'/tail'].append(y+v)
                clocks[key+'/issue'].append(y)
                for part in ('all','initial') if q!=prev else ('all',):
                    for suffix in ('all','q'+str(q)):
                        counts[key+'/'+part+'/'+suffix].update(n=1, correct=b==1<<q,
                            excluded=not b&(1<<q),old=a==1<<q,dropped=not a&(1<<q))
                local[q].update(n=1,correct=b==1<<q,excluded=not b&(1<<q))
                prev=q
        verify(len(local)==6)
        gates[key].update(n=1,passed=all(5*d['correct']>=4*d['n'] and
                           20*d['excluded']<=d['n'] for d in local.values()))
    totals,checks=defaultdict(Counter),defaultdict(Counter)
    for series,c,w in h.earlier_logs():
        for (fam,mode,i,group),(_,_,_,lines) in zip(fixed,rows['rows'],strict=True):
            if fam!='replay':
                continue
            for name,method in (('front','base'),('tail','front')):
                key='/'.join((series,mode,name))
                local=defaultdict(Counter)
                for k,events in enumerate(lines):
                    for q,mask,arrive,work,both,late in h.charge(c[i,mode,k],w[i,mode,k],
                                  c[i,'control',k],w[i,'control',k],events,group[k],method):
                        ok=mask==1<<q
                        metrics=dict(n=1,correct=ok,excluded=not mask&(1<<q),
                                     arrival=ok and arrive,work=ok and work,paired=ok and both)
                        local[q].update(metrics)
                        for suffix in ('all','q'+str(q)):
                            totals[key+'/'+suffix].update(metrics)
                verify(len(local)==6)
                checks[key].update(n=1)
                for col in ('arrival','work','paired'):
                    checks[key][col]+=all(5*d[col]>=4*d['n'] and 20*d['excluded']<=d['n']
                                          for d in local.values())
    return dict(ns={k:h.dist(v) for k,v in clocks.items()},gates=gates,counts=counts,
                replay=dict(gates=checks,counts=totals))


if __name__=='__main__':
    if sys.argv[1:]==['--collect-once']:
        capture()
    else:
        verify(sys.argv[1:] in ([],['--write']))
        data=(json.dumps(score(),sort_keys=True,indent=2)+'\n').encode()
        if sys.argv[1:]:
            with OUT.open('xb') as f:
                f.write(data)
        verify(data==OUT.read_bytes())
        print(sha256(data).hexdigest())
