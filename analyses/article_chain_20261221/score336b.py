"""Evaluate the frozen masks, including negative controls and changed decisions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336b as c
from capture336b import z,check,digest,cap,MODES,BASE
from score334 import count,metadata
from score334c import older
from score335 import measure,passed


def old(r):
    totals = older({k:r[k] for k in z.OLD},c.OLD)
    phase = defaultdict(lambda:defaultdict(Counter))
    for path in z.c.ZIPS:
        rows = json.loads(zlib.decompress((c.OLD/path).read_bytes()))
        for i,rec in enumerate(rows):
            q = [x[6] for x in rec['rows']]
            all_masks = {k:cap.unpack(a) for k,a in r[Path(path).stem][str(i)].items()}
            for k,answers in all_masks.items():
                ref = all_masks['link' if k=='linked' else BASE]
                for x,y,a,b in zip(rec['rows'],q,answers,ref,strict=True):
                    for key in ('q'+str(y),x[5],'all'):
                        phase[k][key].update(n=1,correct=int(a==1<<y),excluded=int(not a&(1<<y)),
                            gained=int(b!=1<<y==a),lost=int(a!=1<<y==b),
                            new=int(bool(b&(1<<y)) and not a&(1<<y)),saved=int(bool(a&(1<<y)) and not b&(1<<y)))
    return dict(records=totals,phase=phase)


def score_pair(table,group,pair,bounds,methods):
    for k in MODES:
        byq = defaultdict(Counter)
        early,possible = set(),set()
        ref = methods['link' if k=='linked' else BASE]
        for line,packed,prior in zip(pair,methods[k],ref,strict=True):
            for (t,q,_),a,b in zip(line,cap.unpack(packed),cap.unpack(prior),strict=True):
                measure(byq,q,a)
                bit = 1<<q
                byq['q'+str(q)].update(gained=int(b!=bit==a),lost=int(a!=bit==b),
                                       new=int(bool(b&bit) and not a&bit),
                                       saved=int(bool(a&bit) and not b&bit))
                if q and t-12*bounds[q-1]<3000:
                    possible.add(q)
                    if a==bit:
                        early.add(q)
        check(len(byq)==6)
        for q in range(1,6):
            byq['q'+str(q)].update(early=int(q in early),silent=int(q not in possible),starts=1)
        dst = table[group+'/'+k]
        dst['gate'].update(records=1,passed=int(passed(byq)))
        for key,d in byq.items():
            dst[key].update(d)
            dst['total'].update(d)
            dst[key]['failed']+=int(d['correct']*5<4*d['n'] or d['excluded']*20>d['n'])


def series(r):
    out = defaultdict(lambda:defaultdict(Counter))
    twins = defaultdict(Counter)
    for i,sections in z.sources(c.OLD):
        for d in (1000,2000,4000):
            for step in (50,125,300):
                for drop in (0,1):
                    prefix = f'{i}/{d}/{step}/{drop}/'
                    check(r['grid'][prefix+'0']==r['grid'][prefix+'1'])
                    score_pair(out,f'grid{drop}',z.grid(i,sections,d,step),
                        [d*k for k in range(5)],r['grid'][prefix+'0'])
    for name,sections in c.more():
        row = r['varied'][name]
        for k,a in row['control'].items():
            twins['open/'+k].update(n=1,q2=int(a==4),q0=int(a==1),
                                   q0_ex=int(not a&1),q2_ex=int(not a&4))
        for d in range(3):
            pair,bounds = c.varied(d,sections)
            for drop in (0,1):
                score_pair(out,f'varied{drop}',pair,bounds,row[f'{d}/{drop}'])
    for tag,methods in r['twins'].items():
        q = int(tag.split('/')[1])
        for k,(a,b,missing) in methods.items():
            check(missing==63)
            twins['pause/'+k].update(n=1,continued=int(a==1<<q),q0_ex=int(not a&1),
                       fresh=int(b==1),fresh_ex=int(not b&1),hidden_both=int(a==1==1<<q))
    return dict(schedules=out,controls=twins)


def current(r):
    tables = defaultdict(lambda:defaultdict(Counter))
    for i,(ref,edges,_,views) in enumerate(metadata(c.ROOT)):
        a = {k:cap.unpack(v) for k,v in r['r08b'][str(i)].items()}
        for view,labels in views.items():
            for k in MODES:
                dst = tables[view+'/'+k]
                n,ok = count(dst,ref,labels,edges,a[k],a['link' if k=='linked' else BASE],0,len(ref))
                if i in cap.FULL:
                    check(n==6)
                    dst['six'].update(records=1,passed=int(ok))
    return tables


if __name__=='__main__':
    seal = json.loads(c.SEAL.read_bytes())
    check(seal['forecasts']==digest(c.F) and seal['code']==c.pins())
    cap.audit.provenance(c.ROOT)
    rows = json.loads(c.F.read_bytes())
    c.verify(rows)
    data = dict(legacy=old(rows),r08b=current(rows),**series(rows))
    file = HERE/'results336b.json'
    if sys.argv[1:]==['--write']:
        with file.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,sort_keys=True,indent=2)+'\n')
    check(json.loads(file.read_bytes())==data)
    print('336b verified')
