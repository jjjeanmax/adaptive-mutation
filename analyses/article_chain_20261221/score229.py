"""Audit the sealed runs on unchanged primary labels and receiver deadlines."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live229 as live
import score228c as old
from score228c import HERE, a, check, c, t, prior

LOCK = '0bc1da879d588887c873220d4673128684198bbfc6d3839d8a3584a30be4391d'
Q = range(6)


def load():
    src = HERE/'records229.zb64'
    check(a.c.digest(src)==LOCK)
    doc = json.loads(zlib.decompress(b64decode(src.read_bytes().strip(),validate=True)))
    check(doc['pins']==live.pins())
    check(doc['compressed']=={str(n):len(zlib.compress(live.PAYLOAD[:n])) for n in live.SIZES})
    return doc


def compare(x,y):
    # Both original masks retained, the higher cut must be identical.
    check(len(x)==len(y)==2 and x[1]==y[1])
    check(type(y[0]) is int and 0<y[0]<64 and y[0]&x[0]==x[0])


def verify(doc):
    before = old.load()['records']
    expected = {k.rsplit('/',1)[0]+'/'+arm for k in before for arm in live.ARMS}
    check(set(doc['records'])==expected)
    for k,(rows,bins,setup,tail,fast,single) in doc['records'].items():
        block,arm = k.rsplit('/',1)
        reference = before[block+('/control' if arm=='control' else '/dispatch')]
        check([fast,single]==reference[4:])
        check(all(type(x) is int and x>=0 for x in (setup,tail)))
        for row,prev in zip(rows,reference[0],strict=True):
            check(row[0]==prev[0] and row[1]==row[2])
            if arm=='boundary':
                for x,y in zip(prev[1],row[1],strict=True):
                    compare(x,y)
            else:
                check(row[:3]==prev[:3])
    return doc


def grade(root,doc):
    _,jobs = c.s.verified()
    stats = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(list)
    runs = defaultdict(list)
    equal = {}
    for i,rec in enumerate(live.f.m.source(root)):
        refs = t.prior.reference(rec)
        pairs,first = t.prior.groups(refs)
        for mode in t.frozen.MODES:
            key = f'{i}/{mode}'
            groups = list(live.original.batches(rec,i,mode,jobs['jobs'][key]))
            for r in range(2):
                for size in live.SIZES:
                    part = f'{key}/{r}/{size}'
                    ctl = doc['records'][part+'/control'][0]
                    for arm in live.ARMS:
                        log,bins,setup,tail,_,_ = doc['records'][part+'/'+arm]
                        totals = Counter()
                        out = []
                        prefix = f'{mode}/{r}/{size}/{arm}'
                        for row,control,group in zip(log,ctl,groups,strict=True):
                            sizes,masks,used,ts = row
                            check(sizes==[group[3].count(x) for x in (0,1)])
                            valid = prior.timing(ts,control[3])
                            for mask,lane in zip(masks,group[3],strict=True):
                                totals[lane,tuple(mask)] += doc['compressed'][str(size)]
                                out.append((mask,valid[1]))
                                delays[prefix].append(ts[4])
                        check(bins==sorted([lane,*mask,m] for (lane,mask),m in totals.items()))
                        if arm=='control':
                            continue
                        predictions = [x for x,_ in out]
                        check(equal.setdefault((key,arm),predictions)==predictions)
                        for j,cut in enumerate(t.frozen.CUTS):
                            akey = prefix+'/'+cut
                            cell = stats[akey]
                            run = [Counter() for q in Q]
                            for pos,((ms,ok),ref) in enumerate(zip(out,refs,strict=True)):
                                y = ref[3]
                                mask = ms[j]
                                correct = mask==1<<y
                                excluded = not mask & (1<<y)
                                f = dict(n=1,correct=int(correct),excluded=int(excluded),
                                         edge_excluded=int(excluded and ref[5]),
                                         common=int(correct and ok),ambiguous=int(mask.bit_count()>1))
                                run[y].update(f)
                                cell[f'q{y}'].update(f)
                                cell['all'].update(f)
                                if pos in first:
                                    cell['first'].update(f)
                                    cell[f'first_q{y}'].update(f)
                            for y,l,h,_ in pairs:
                                check(refs[l][3]==0 and refs[h][3]==y)
                                both = out[l][0][j]==1 and out[h][0][j]==1<<y
                                cell['pairs'].update(n=1,correct=int(both),
                                    common=int(both and out[l][1] and out[h][1]))
                            runs[akey].append([[x['n'],x['common'],x['excluded']] for x in run])
    check(len(stats)==32 and len(delays)==24)
    baseline = json.loads((HERE/'score228c.json').read_bytes())['stats']
    for k,cell in stats.items():
        check(cell['all']['n']==6088 and cell['first']['n']==93 and cell['pairs']['n']==524)
        cell['passed'] = [q for q in Q if prior.prev.passed(cell[f'q{q}'],'common')]
        full = [rows for rows in runs[k] if all(n for n,_,_ in rows)]
        check(len(full)==4 and len(runs[k])==12)
        cell['full_pass'] = sum(all(5*r>=4*n and 20*e<=n for n,r,e in rows) for rows in full)
        if '/dispatch/' in k or k.endswith('/fixed'):
            for q in Q:
                for f in ('n','excluded','correct'):
                    check(cell[f'q{q}'][f]==baseline[k.replace('boundary','dispatch')][f'q{q}'][f])
    return dict(records=LOCK,script=a.c.digest(Path(__file__)),corporate=None,
                original_delivery=None,stats=stats,runs=runs,
                choice_ns={k:prior.summary(v) for k,v in delays.items()})


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = grade(Path(sys.argv[1]),verify(load()))
    print(c.verify_or_write(HERE/'score229.json',result,len(sys.argv)==3))
