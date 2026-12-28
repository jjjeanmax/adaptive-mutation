"""Cross-check recovery assumptions against prior scores and new ordinary streams."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture295b as c
from capture295b import a, g, cap, check, HERE, verify_or_write
import score295 as earlier
from score294c import old

OUT = HERE/'scores295b.json'


def routine(data):
    summary = defaultdict(Counter)
    details = {}
    groups = defaultdict(lambda:defaultdict(Counter))
    for k,data_row in data.items():
        rows = cap.unpack(data_row)
        table = defaultdict(Counter)
        prefix = k.split('/')[2] if len(k.split('/'))==4 else 'all'
        for row in rows:
            for name,ans in zip(g.MODES,row,strict=True):
                old.count(table[name],1,ans,row[0])
        for name,t in table.items():
            summary[name].update(t)
            groups[prefix][name].update(t)
        details[k] = {name:[t['n'],t['correct'],t['excluded']] for name,t in table.items()}
    return dict(total=summary,groups=groups,by_condition=details)


def score(root):
    data = json.loads(c.OUT.read_bytes())
    check(data['pins']==c.pins() and tuple(data['arms'])==g.MODES)
    check(a.c.digest(c.OUT)=='746ebf5ec0b3d0f2c07095eb17f9edcc8d09ba08378681743ecd0059a854bf3e')
    previous = json.loads(earlier.OUT.read_bytes())
    phases_by_key = {}
    controls = {k:routine(data[k]) for k in ('normal','parallel','additional','repeat','stagger')}
    for k in ('normal','parallel','additional','repeat'):
        for name in ('base','order','resumed'):
            check(controls[k]['total'][name]==previous['controls'][k]['total'][name])
    result = {}
    totals = defaultdict(Counter)
    inputs = list(old.s.metadata(root))
    for mode in cap.MODES:
        sequences = [cap.unpack(data['archive'].pop(f'{i}/{mode}')) for i in range(len(inputs))]
        for view in old.s.PROTOCOL.VIEWS:
            table = defaultdict(Counter)
            phases = None
            by_q = {k:[Counter() for q in range(6)] for k in g.MODES}
            for info,seq in zip(inputs,sequences,strict=True):
                refs,pairs,first,phases = info
                counts = {m:[Counter() for q in range(6)] for m in g.MODES}
                for j,(row,q) in enumerate(zip(seq,phases[view],strict=True)):
                    bit = 1<<q
                    base,order,resumed,overlap,generation,paired = row
                    check(all(z in (base,base|1) for z in row) and paired==overlap&generation and order<=paired)
                    for name,ans in zip(g.MODES,row,strict=True):
                        old.count(counts[name][q],bit,ans,base)
                        if j in first:
                            table[name].update(first=1,first_correct=int(ans==bit))
                for col,name in enumerate(g.MODES):
                    six = counts[name]
                    if all(t['n'] for t in six):
                        table[name].update(full=1,passed=cap.prior.passes(six))
                    for q,t in enumerate(six):
                        by_q[name][q].update(t)
                        table[name].update(t)
                        table[name].update({f'lost_q{q}':t['lost']})
                    for q,l,h,_ in pairs:
                        ok = int(seq[l][col]==1 and seq[h][col]==1<<q)
                        table[name].update(pairs=1,correct_pairs=ok,q3_correct=int(q==3)*ok)
            key = mode+'/'+view
            for name,t in table.items():
                if name in ('base','order','resumed'):
                    check(t==previous['results'][key][name])
                totals[name+'/'+view].update(t)
            result[key] = table
            if mode in ('clean','both_bursts/0'):
                phases_by_key[key] = by_q
    check(not data['archive'])
    checks = {}
    for name in g.MODES:
        archives = all(t[name]['passed']==4 and not t[name]['lost'] and not t[name]['added']
                       and t[name]['correct_pairs']>=t['base']['correct_pairs'] for t in result.values())
        normal = {k:all(20*tab[name][2]<=tab[name][0] for tab in v['by_condition'].values())
                  for k,v in controls.items()}
        correct = {k:all(5*tab[name][1]>=4*tab[name][0] for tab in v['by_condition'].values())
                   for k,v in controls.items()}
        checks[name] = dict(archives=archives,controls=normal,correct=correct,
                            gate=archives and all(normal.values()) and all(correct.values()))
    return dict(capture=a.c.digest(c.OUT),criteria=checks,controls=controls,results=result,
                totals=totals,phases=phases_by_key,corporate=None,delivery=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,score(Path(sys.argv[1])),bool(sys.argv[2:])))
