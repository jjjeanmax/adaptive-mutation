"""Verify the stored forecasts, comparators and worst-case gates without raw input."""
from collections import Counter, defaultdict
import json
from capture292b import check, c, a, ALTS, old, verify_or_write, HERE
import score292b as extended

OUT = HERE/'audit292.json'


def table(pair, group, extra):
    rows = [group[k] for k in group]
    for name,val in pair['totals'].items():
        cells = defaultdict(Counter)
        passed = 0
        counts = Counter()
        for row in rows:
            arm = row[name]
            gates = []
            n = arm['counts']['unresolved']
            for q,v in enumerate(arm['limits']):
                y = arm['cells'][f'q{q}']
                n += y['n']
                check(y['correct']+y['wrong']+y['ambiguous']==y['n'])
                check(y['wrong']<=y['excluded']<=y['wrong']+y['ambiguous'])
                ok = v[4][0]>0 and 5*v[0][1]>=4*v[0][0] and 20*v[2][2]<=v[2][0]
                gates.append(ok)
                check(not ok or all(5*j>=4*m and 20*e<=m for m,j,e in v))
            check(n==arm['counts']['n'] and all(gates)==arm['passed'])
            if not extra:
                check(gates==arm['gates'])
            for k,v in arm['cells'].items():
                cells[k].update(v)
            counts.update(arm['counts'])
            passed+=int(all(gates))
        for q in range(6):
            cells['known'].update(cells[f'q{q}'])
        check(cells==val['cells'] and counts==val['counts'] and passed==val['conditions'])
        check(counts['n']==458500 and counts['unresolved']==4864)
        check(cells['timing']['n']==12176 and cells['timing']['positive']==800)
        check(cells['first']['n']==6490 and cells['known']['n']==453636)
        check(cells['pairs_joint' if extra else 'pairs']['n']==48006)


def verify():
    sources = {}
    for module,report in ((old.trial,old),(extended.trial,extended)):
        obs = json.loads(module.OUT.read_bytes())
        out = json.loads(report.OUT.read_bytes())
        check(obs['pins']==module.pins() and a.c.digest(module.OUT)==out['forecast'])
        sources[report] = obs,out
    raw,r = sources[old]
    addon,z = sources[extended]
    check(z['source']==r['forecast']==extended.trial.SOURCE)
    group = {k:v['methods'] for k,v in r['conditions'].items()}
    table(r,group,False)
    table(z,z['conditions'],True)
    check(set(z['conditions'])==set(group) and len(group)==8)
    base = r['totals']['joint']
    for src,all_rows in ((r,group),(z,z['conditions'])):
        for name,val in src['totals'].items():
            if src is r and name in ('base','joint'):
                continue
            crit = r['criteria'][name] if src is r else val
            cells = val['cells']
            pairs = cells['pairs' if src is r else 'pairs_joint']
            no_growth = True
            for row in all_rows.values():
                growth = row[name]['growth']
                no_growth &= max((growth if src is r else growth['joint']).values())<=0
            check(crit['checks']==dict(conditions=val['conditions']>base['conditions'],
                pairs=pairs['correct']>base['cells']['pairs']['correct'],
                first=cells['first']['correct']>=base['cells']['first']['correct'],
                no_growth=no_growth))
            check(crit['passed']==all(crit['checks'].values()))
            for field in ('known','first','pairs'):
                orig=base['cells'][field]
                v=pairs if field=='pairs' else cells[field]
                check(v['correct']==orig['correct']+v['gain']-v['loss'])
    totals = defaultdict(Counter)
    changes = defaultdict(Counter)
    counters = defaultdict(Counter)
    for k,obj in addon['records'].items():
        part,id_,mode = k.split('/')
        check(mode=='both_bursts')
        clean = old.decode(raw['records'].pop(f'{part}/{id_}/clean'))
        masked = old.decode(raw['records'].pop(k))
        aux = c.unpack(obj,4)
        for x,y,extra in zip(clean,masked,aux,strict=True):
            kind = x[6]
            check(kind and y[6] in (0,kind) and x[7:]==y[7:])
            check(all(j==x[1] for j in x[2:6]))
            for tag,line in (('clean',x),(mode,y)):
                for col,label in enumerate(('both','single','shift')):
                    proposed = line[7+col]
                    scope = 'hidden' if not line[6] else 'visible'
                    totals[part+'/'+tag+'/'+label+'_'+scope].update(
                        n=1,matched=int(proposed==kind),miss=int(not proposed),
                        wrong=int(proposed not in (0,kind)))
            if y[6]:
                check(extra==(y[1],)*4)
            else:
                v = counters[str(kind)]
                v.update(hidden=1,signal=int(bool(y[7])),changed=int(y[1]!=y[2]),
                         ideal_change=int(y[1]!=extra[3]))
                check(extra[2]==(extra[3] if kind in (4,5) else y[1]))
                if y[7]:
                    check(y[7]==kind and y[2]==extra[2])
                else:
                    check(extra[0]==extra[1]==y[1]==y[2])
                check(extra[0] in (y[2],y[1]|y[2]) and extra[1] in (extra[0],y[2]))
            for name,col in zip(ALTS,extra,strict=True):
                changes[name].update(joint=int(col!=y[1]),both=int(col!=y[2]))
    check(not raw['records'])
    expected = {key+'/'+k:v for key,g in r['conditions'].items() for k,v in g['evidence'].items()}
    check(totals==expected)
    for k,x in changes.items():
        check(all(val==z['totals'][k]['counts'][comp] for comp,val in x.items()))
    return dict(by_type=counters,changes=changes,forecast=r['forecast'],extension=z['forecast'])


if __name__=='__main__':
    import sys
    check(sys.argv[1:] in ([],['--write']))
    print(verify_or_write(OUT,verify(),bool(sys.argv[1:])))
