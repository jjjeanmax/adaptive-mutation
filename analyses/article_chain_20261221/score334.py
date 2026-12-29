"""Count paired differences only after publication of forecast fingerprints."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture334 as c
from capture334 import cap, check, digest
from score329d import metadata

NAMES = ('329','333')
FIELDS = ('n','correct','excluded','lost','gained','new_exclusions','saved','changed')


def inc(a,v):
    for k,x in enumerate(v):
        a[k]+=x


def count(table,ref,labels,edges,answers,old,lo,hi):
    check(len(labels)==len(answers)==len(ref)==len(old) and 1<=min(answers)<=max(answers)<=63)
    per = [[0]*len(FIELDS) for _ in range(6)]
    sub = [[0]*len(FIELDS) for _ in range(2)]
    for j in range(lo,hi):
        y = labels[j]
        mask = 1<<y
        a,b = answers[j],old[j]
        x,z = not a&mask,not b&mask
        v = (1,a==mask,x,b==mask and a!=mask,a==mask and b!=mask,x and not z,z and not x,a!=b)
        inc(per[y],v)
        inc(sub[int(ref[j][2]=='agent')],v)
    for i,vals in enumerate(per):
        d = dict(zip(FIELDS,vals))
        table[f'q{i}'].update(d)
        table['total'].update(d)
    for k,vals in zip(('legit','agent'),sub):
        table[k].update(dict(zip(FIELDS,vals)))
    for q,x,y,_ in edges:
        if q==3 and lo<=x<hi and lo<=y<hi:
            table['pairs']['n']+=1
            table['pairs']['both']+=int(answers[x]==1 and answers[y]==8)
    return sum(bool(v[0]) for v in per),all(
        n>0 and 5*t>=4*n and 20*e<=n for n,t,e,*_ in per)


def score(root,directory):
    archive = directory/'forecasts334.json'
    old = directory.parent/'series333'/'forecasts333.json'
    seal = json.loads((HERE/'seal334.json').read_bytes())
    check(digest(archive)==seal['forecasts'] and seal['code']==c.pins(directory))
    check(seal['binary']==json.loads((HERE/'seal333.json').read_bytes())['binary'])
    cap.audit.provenance(root)
    rows,base = (json.loads(f.read_bytes()) for f in (archive,old))
    valid = c.profiles(directory)
    out = defaultdict(lambda:defaultdict(Counter))
    gate = defaultdict(lambda:defaultdict(list))
    lengths = defaultdict(Counter)
    details = {}
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        prior = base.pop(str(i))
        packet = rows.pop(str(i))
        n = len(ref)
        check(len(packet)==45+(294 if i in cap.FULL else 0))
        check({int(k) for k in packet if '/' not in k}==set(valid))
        for key,(lo,hi,answers,info) in packet.items():
            ds,*rest = key.split('/')
            j = int(ds)
            check(0<lo<hi<=n and hi-lo>=len(valid[j]))
            if rest:
                m,gap = rest
                check(j in c.IDX and i in cap.FULL and 0<=int(m)<49 and len(info)==2)
                condition = 'loss'+ds
                baseline = [prior['loss'][f'{m}/{gap}/100'][arm][0] for arm in (0,2)]
                group = m
            else:
                condition = 'clean'
                baseline = [prior['intact']['100'][arm] for arm in (3,5)]
                group = ds
            lengths[condition][hi-lo]+=1
            decoded = list(map(cap.unpack,answers))
            for view,labels in views.items():
                for a,(method,answer,b) in enumerate(zip(NAMES,decoded,baseline,strict=True)):
                    old_masks = cap.unpack(b)
                    head = f'{condition}/{view}/{method}'
                    for part,left,right in [('all',0,n),('in',lo,hi),('before',0,lo),('after',hi,n)]:
                        table = out[f'{head}/{part}']
                        num,passed = count(table,ref,labels,edges,answer,old_masks,left,right)
                        table['represented'][str(num)]+=1
                        if i in cap.FULL and part in ('all','in'):
                            if num==6:
                                table['six']['eligible']+=1
                                table['six']['passed']+=int(passed)
                            if part=='all':
                                check(num==6)
                                gate[head][group].append(passed)
                        if part=='in' and not rest:
                            details.setdefault(str(i),{}).setdefault(ds,dict(
                                n=hi-lo,agent=sum(r[2]=='agent' for r in ref[lo:hi])))
                            details[str(i)][ds][view]=[sum(l==q for l in labels[lo:hi]) for q in range(6)]
                    if a:
                        count(out[f'{condition}/{view}/paired/in'],ref,labels,edges,answer,decoded[0],lo,hi)
    check(not rows and not base and len(gate)==16)
    gates = {}
    for k,groups in gate.items():
        clean = k.startswith('clean/')
        check(len(groups)==(45 if clean else 49))
        check(all(len(x)==(4 if clean else 8) for x in groups.values()))
        gates[k] = dict(passed=sum(map(all,groups.values())),n=len(groups),
                        failed=[int(g) for g,x in groups.items() if not all(x)])
    details_path = directory/'segments334.json'
    raw = json.dumps(details,sort_keys=True,separators=(',',':')).encode('ascii')
    if not details_path.exists():
        with details_path.open('xb') as f:
            f.write(raw)
    check(details_path.read_bytes()==raw)
    return dict(counts=out,gates=gates,lengths=lengths,segments=digest(details_path))


if __name__=='__main__':
    directory = Path(sys.argv[2]).resolve(strict=True)
    check(directory.drive.upper()=='G:')
    report = score(Path(sys.argv[1]),directory)
    result = json.dumps(report,sort_keys=True,ensure_ascii=True,separators=(',',':'))+'\n'
    path = HERE/'scores334.json'
    if '--write' in sys.argv:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(result)
    check(result==path.read_text('utf8'))
    print(digest(path))
