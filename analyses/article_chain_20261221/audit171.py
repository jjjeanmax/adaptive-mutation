"""Post-hoc audit of the paired clocks. No classification rules are fitted."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import score171t as sealed
from capture171t import forecasts, masks, a, c, check, digest, read, save, HERE
from score138 import reference


def verdict(row, control, phase, mask):
    """First failed condition on an *issued* correct prediction."""
    stamp, actual, present = row[2], row[10], row[11]
    check(actual==(mask if present else 63))
    if mask!=1<<phase:
        return 'not_right'
    if not present:
        return 'no_delivery'
    if stamp<=row[1]:
        return 'entry'
    if stamp>=min(row[4],row[7],250_000_000):
        return 'row_use_or_limit'
    if stamp>=control[7]:
        return 'ordinary'
    return 'met'


def audit(root):
    check(digest(HERE/'times171.json')==sealed.TIME)
    a.c.p.p.provenance(root)
    tape, d, scores = read('times171'), forecasts(), read('score171t')
    check(scores['time']==sealed.TIME and d['names']==['base','visible','chosen'])
    breakdown, cross, phase = (defaultdict(Counter) for _ in range(3))
    additional = Counter()
    where = defaultdict(Counter)
    for i,record in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(record))
        refs = reference(record)
        for case in c.MODES:
            lost, *trace = d['entries'][f'r08b/{i}'][1][case]
            _,base,chosen,_ = masks(trace)
            flags = list(c.c.r.losses(len(refs),case,i))
            check(lost==sum(flags))
            for n in a.SIZES:
                key = f'{case}/{n}'
                archived = a.c.p.p.unpack(tape['batches'].pop(f'{key}/{i}'))
                for (_,g),(_,arms) in zip(groups, archived,strict=True):
                    for j,(idx,_,_) in enumerate(g):
                        q = refs[idx][3]
                        changed = base[idx]!=chosen[idx]
                        if changed:
                            check(base[idx]==63 and chosen[idx].bit_count()==1)
                        states = []
                        for pos,name,values in ((1,'base',base),(2,'chosen',chosen)):
                            x = verdict(arms[pos][1][j],arms[0][1][j],q,values[idx])
                            breakdown[key+'/'+name][x] += 1
                            states.append(x)
                        k = 'new' if changed else 'same'
                        cross[key+'/'+k][states[0]+'->'+states[1]] += 1
                        if changed:
                            phase[key+f'/q{q}'][states[1]] += 1
                            reason = 'missing' if flags[idx] else 'current'
                            where[key+'/'+reason][states[1]] += 1
                            if states[1]=='not_right' and n==256:
                                additional[case+f'/q{q}->q{chosen[idx].bit_length()-1}'] += 1
    check(not tape['batches'])
    for k,cell in breakdown.items():
        total = scores['scores'][k+'/all']
        check(sum(cell.values())==total['n']==6088 and cell['met']==total['primary'])
        check(cell['not_right']==6088-total['issue_right'] and
              cell['no_delivery']==total['missing_correct'] and
              cell['entry']==total['entry_tie'])
    return dict(time=sealed.TIME,breakdown=breakdown,cross=cross,
                changed_by_phase=phase,additional_exclusions=additional,by_source=where)


if __name__ == '__main__':
    save('audit171',audit(Path(sys.argv[1])),sys.argv[2:])
