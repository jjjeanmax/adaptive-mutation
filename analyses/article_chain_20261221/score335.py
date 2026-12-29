"""Paired offline diagnostics. Read labels only for scoring sealed forecasts."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture335 as z
from capture335 import ARMS, BASE, OLD, cap, check, digest
from score334 import count, metadata
from score334c import older


def measure(table,q,v):
    check(0<=q<6 and 1<=v<=63)
    row = table[f'q{q}']
    row['n'] += 1
    row['correct'] += int(v==1<<q)
    row['excluded'] += int(not v&(1<<q))


def legacy(rows,old):
    totals = older({k:rows[k] for k in OLD},old)
    phase = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(list)
    for path in z.c.ZIPS:
        name = Path(path).stem
        for j,r in enumerate(json.loads(zlib.decompress((old/path).read_bytes()))):
            good = {}
            for k,packed in rows[name][str(j)].items():
                tab = defaultdict(Counter)
                for x,v in zip(r['rows'],cap.unpack(packed),strict=True):
                    measure(tab,x[6],v)
                for key,val in tab.items():
                    phase[k][key].update(val)
                if len(tab)==6:
                    good[k] = passed(tab)
            if good:
                for k,ok in good.items():
                    if ok!=good['physical/none']:
                        changes[k].append([name,j,int(ok)])
    for k in ARMS:
        check(sum(phase[k][f'q{q}']['n'] for q in range(6))==269592)
    return dict(records=totals,phase=phase,changed_vs_bare=changes)


def passed(t):
    return all(x['n'] and 5*x['correct']>=4*x['n'] and 20*x['excluded']<=x['n']
               for x in (t[f'q{q}'] for q in range(6)))


def grid(data,old):
    summary = defaultdict(lambda:defaultdict(Counter))
    check(len(data)==216)
    for i,sections in z.sources(old):
        for d in (1000,2000,4000):
            for s in (50,125,300):
                pair = z.grid(i,sections,d,s)
                for drop in (0,1):
                    prefix = f'{i}/{d}/{s}/{drop}/'
                    fields = data[prefix+'0']
                    check(fields==data[prefix+'1'] and set(fields)==set(ARMS))
                    for key in ARMS:
                        byq = defaultdict(Counter)
                        available,early = set(),set()
                        for line,packed in zip(pair,fields[key],strict=True):
                            for (t,q,_),v in zip(line,cap.unpack(packed),strict=True):
                                measure(byq,q,v)
                                if q and t-12*d*(q-1)<250*12:
                                    available.add(q)
                                    if v==1<<q:
                                        early.add(q)
                        check(len(byq)==6)
                        for q in range(1,6):
                            byq[f'q{q}'].update(starts=1,early=int(q in early),
                                               silent=int(q not in available))
                        for group in ('all',f'drop{drop}',f'{d}/{s}/{drop}'):
                            out = summary[f'{group}/{key}']
                            out['gate'].update(records=1,passed=int(passed(byq)))
                            for name,m in byq.items():
                                out[name].update(m)
                                out['total'].update(m)
    return summary


def controls(data):
    check(len(data)==24)
    totals = defaultdict(Counter)
    for tag,results in data.items():
        i,q,g = map(int,tag.split('/'))
        check(i in range(6) and q in (3,5) and g in (400,4000))
        for key in ARMS:
            a,b,lost = results[key]
            check(1<=a<=63 and 1<=b<=63 and lost==63)
            for name in ('all',str(q),f'{q}/{g}'):
                totals[name+'/'+key].update(n=1,continued=int(a==1<<q),fresh=int(b==1),
                    hidden_pair=int(a==1<<q and a==1),new_pair=int(a==1<<q and b==1),
                    hidden_q0_ex=int(not a&1),fresh_q0_ex=int(not b&1),abstain=int(lost==63))
    return totals


def current(rows,root):
    result = defaultdict(lambda:defaultdict(Counter))
    same = defaultdict(list)
    for i,(ref,edges,_,views) in enumerate(metadata(root)):
        answers = {k:cap.unpack(v) for k,v in rows[str(i)].items()}
        for view,labels in views.items():
            for k in ARMS:
                key = f'{view}/{k}'
                tab = result[key]
                values = answers[k]
                n,ok = count(tab,ref,labels,edges,values,answers[BASE],0,len(ref))
                if i in cap.FULL:
                    check(n==6)
                    tab['six'].update(records=1,passed=int(ok))
                for q,x,y,_ in edges:
                    if q==3:
                        same[key].append([i,x,y,values[x],values[y]])
    return dict(tables=result,pairs=same)


def score(root,old,directory):
    seal = json.loads((HERE/'seal335.json').read_bytes())
    f = directory/'forecasts335.json'
    check(seal['forecasts']==digest(f) and seal['code']==z.pins(directory,old))
    cap.audit.provenance(root)
    rows = json.loads(f.read_bytes())
    z.validate(directory,rows)
    return dict(legacy=legacy(rows,old),grid=grid(rows['grid'],old),
                twins=controls(rows['twins']),r08b=current(rows['r08b'],root))


if __name__=='__main__':
    root,old,directory = map(Path,sys.argv[1:4])
    result = score(root,old,directory)
    target = HERE/'results335.json'
    if sys.argv[4:]==['--write']:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    check(json.loads(target.read_bytes())==result)
    print('335 verified')
