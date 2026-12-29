"""Join frozen forecasts to both phase views, preserving all denominators."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture333 as p
from capture333 import cap, check
from score329d import metadata


def count(table,ref,labels,edges,answers):
    check(len(labels)==len(answers)==len(ref) and 1<=min(answers)<=max(answers)<=63)
    per = [Counter() for _ in range(6)]
    sub = [Counter() for _ in range(2)]
    for x,y,row in zip(answers,labels,ref):
        mask = 1<<y
        for c in (per[y],sub[int(row[2]=='agent')]):
            c['n']+=1
            c['correct']+=int(x==mask)
            c['excluded']+=int(not x&mask)
            c['multi']+=int(x.bit_count()>1)
            c['q0_only']+=int(x==1)
    ok = 0
    for i,c in enumerate(per):
        if c and 5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n']:
            ok+=1
        table[f'q{i}'].update(c)
        table['total'].update(c)
    for k,c in zip(('legit','agent'),sub):
        table[k].update(c)
    hit = table['pairs']
    for q,x,y,_ in edges:
        if q==3:
            hit['n']+=1
            hit['both']+=int(answers[x]==1 and answers[y]==8)
    return ok==6


def score(root,archive):
    frozen = json.loads((HERE/'seal333.json').read_bytes())
    raw = archive.read_bytes()
    check(frozen['forecasts']==sha256(raw).hexdigest() and frozen['code']==p.pins())
    runs = json.loads(raw)
    check(len(runs)==12)
    out = defaultdict(lambda:defaultdict(Counter))
    modes = defaultdict(Counter)
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        result = runs.pop(str(i))
        unit = dict(zip(p.CORE, result['intact']['100'],strict=True))
        for f in p.FACTORS:
            packet = result['intact'].pop(str(f))
            for method,col in zip(p.CORE,packet,strict=True):
                masks = cap.unpack(col)
                for view,labels in views.items():
                    key = f'intact/{view}/{method}/{f}'
                    ok = count(out[key],ref,labels,edges,masks)
                    if i in cap.FULL:
                        out[key]['six']['records']+=1
                        out[key]['six']['passed']+=ok
                    if f!=100:
                        original = cap.unpack(unit[method])
                        out[key]['consistency']['same']+=sum(a==b for a,b in zip(masks,original,strict=True))
        check(not result['intact'])
        check(len(result['loss'])==(882 if i in cap.FULL else 0))
        for tag,cols in result['loss'].items():
            m,gap,f = map(int,tag.split('/'))
            for name,(col,rejoin,fork) in zip(p.ARMS,cols,strict=True):
                masks = cap.unpack(col)
                for view,labels in views.items():
                    key = f'loss/{view}/{name}/{f}'
                    ok = count(out[key],ref,labels,edges,masks)
                    modes[key,m].update(n=1,passed=int(ok))
                    out[key]['recovery'].update(n=1,resumed=int(rejoin>=0),forks=int(fork>=0))
    check(not runs and len(modes)==3*9*2*49)
    for (key,m),row in modes.items():
        check(row['n']==8)
        out[key]['six'].update(modes=1,passed=int(row['passed']==8),cells_ok=row['passed'])
    for k,v in out.items():
        check(v['total']['n']==(6088 if k.startswith('intact') else 226478))
    x = out['loss/primary/legacy/100']
    check(x['six']['passed']==49 and x['total']['correct']==213637 and x['total']['excluded']==1140)
    return out


if __name__=='__main__':
    data = score(Path(sys.argv[1]),Path(sys.argv[2]))
    with (HERE/'scores333.json').open('x',encoding='utf8',newline='\n') as fp:
        fp.write(json.dumps(data,sort_keys=True,indent=2)+'\n')
    print(len(data))
