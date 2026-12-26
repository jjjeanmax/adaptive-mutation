"""Join the two frozen outputs with labels. Never infer intent from a path."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import reference_order146 as order
import score206 as old
import live207 as live
from predict207 import c, check, HERE, v, digest, save, Options, PARTS, CASES

SEAL = '1f6f6468fdf2e0e53579c42acd84606fb361f431ad910b5d65071ddaffc7f21e'
LIVE = '0361d229991bd159a2f412118da3ea69cc6eaac31d91e78167f49925667da6f9'


def decode(cols,n):
    check(len(cols)==len(Options._fields))
    return list(zip(*(old.unpack({'masks':s},n) for s in cols),strict=True))


def verified():
    check(digest(HERE/'sealed207.json')==SEAL and digest(HERE/'live207.json')==LIVE)
    raw = c.read('sealed207')
    control = c.read('live207')
    check(raw['pins']==live.x.pins() and tuple(raw['names'])==Options._fields
          and control['pins']==live.pins())
    return raw['runs'],control['rows']


def cell():
    return defaultdict(Counter)


def record(row,q,group):
    bit = 1<<q
    base = row[0]
    for key,value in zip(Options._fields,row,strict=True):
        check(1<=value<=63 and (value==base or (value&base==value and value.bit_count()==1)))
        group[key].update(n=1,correct=int(value==bit),excluded=int(not value&bit),
                          uncertain=int(value.bit_count()>1),changed=int(value!=base),
                          wrong=int(value.bit_count()==1 and value!=bit),
                          gained=int(value==bit and base!=bit),
                          extra=int(bool(base&bit) and not value&bit))


def controls(rows):
    results = defaultdict(cell)
    counts = Counter()
    end = 0
    for (kind,fault,_),(label,problem,log,totals,cols) in zip(live.design(),rows,strict=True):
        check((kind,fault)==(label,problem))
        amounts = [Counter(),Counter()]
        freq = [Counter(),Counter()]
        values = decode(cols,len(log))
        excluded = set()
        for j,((service,method,path),stamps,row) in enumerate(
                zip(live.requests(kind),log,values,strict=True)):
            at,sent,used,actual = stamps
            check(0<end<=at<sent<used if end else 0<at<sent<used)
            end = used
            if method=='GET':
                expected = 16 if path=='/info' else 1+3*int(path.split('/')[-1])
            else:
                index = path[1:]
                amounts[service][index] += j+1
                freq[service][index] += 1
                expected = amounts[service][index]
            check(actual==expected)
            counts[method] += 1
            for key,mask in zip(Options._fields,row,strict=True):
                if not mask&1:
                    excluded.add(key)
            for tag in ('all',f'{kind}/{fault}',kind):
                record(row,0,results[tag])
        expected = [[[k,f[k],v[k]] for k in sorted(f)] for f,v in zip(freq,amounts,strict=True)]
        check(totals==expected)
        counts['tasks'] += 1
        for tag in ('all',f'{kind}/{fault}',kind):
            for key,val in results[tag].items():
                val.update(tasks=1,affected=int(key in excluded))
    check(counts=={'tasks':432,'GET':1440,'POST':6912})
    return dict(counts=counts,scores=results)


def audit(folder,root):
    runs,local = verified()
    control = controls(local)
    order.provenance(root)
    missed,stats = Counter(),Counter()
    counts = defaultdict(cell)
    pairs = defaultdict(cell)
    detail = {}
    totals = Counter()
    for part in PARTS:
        for i,rec in enumerate(v.p.archives.series(folder,root,part)):
            refs,first,matched = [],set(),[]
            if part=='r08b':
                refs = old.prior.b.reference(rec)
                labels = [r[3] for r in refs]
                first = old.prior.b.firsts(rec,refs)
                matched,_ = old.prior.b.groups(refs)
                tags = order.ordering(rec,stats=stats)
                check(len(tags)==len(refs))
            else:
                raw,labels,no = v.p.archives.frozen.c.model.w.p.assigned(rec)
                check(raw==v.p.archives.historical_inputs(rec))
                missed[part] += no
            totals[part] += len(labels)
            for mode in v.MODES:
                for case in (CASES if refs else ('pair',)):
                    path = f'{part}/{mode}/{i}/{case}'
                    tag = f'{part}/{mode}/{case}'
                    values = decode(runs.pop(path),len(labels))
                    if refs:
                        detail[path] = per = defaultdict(cell)
                    for j,(row,q) in enumerate(zip(values,labels,strict=True)):
                        record(row,q,counts[tag+'/all'])
                        record(row,q,counts[tag+f'/q{q}'])
                        if refs:
                            r = refs[j]
                            corrected = r[4] if tags[j]=='before' else q
                            record(row,q,per[f'q{q}'])
                            record(row,corrected,counts[tag+f'/order_q{corrected}'])
                            record(row,corrected,per[f'order_q{corrected}'])
                            boundary = 'tie' if r[5] else 'inside'
                            record(row,q,counts[tag+f'/{boundary}_q{q}'])
                            if j in first:
                                record(row,q,counts[tag+f'/first_q{q}'])
                    for q,l,r,_ in matched:
                        for name,a,b in zip(Options._fields,values[l],values[r],strict=True):
                            pairs[tag+f'/q{q}'][name].update(n=1,correct=int(a==1 and b==1<<q))
        print(part,i+1,flush=True)
    check(not runs and totals=={'r08b':6088,'test':24355,'r06':168686})
    check(missed=={'test':314,'r06':1950})
    check(stats['changes']==108 and stats['outside']==8)
    return dict(seal=SEAL,live=LIVE,controls=control,counts=counts,interior=pairs,
                per_run=detail,available=totals,unassigned=missed,
                independent_incidents=None,measured_before_use=None)


if __name__=='__main__':
    save('score207',audit(Path(sys.argv[1]),Path(sys.argv[2])),sys.argv[3:])
