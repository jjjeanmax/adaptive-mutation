"""Paired, post-hoc loss accounting on fixed original clocks, no re-timing."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score172 as scorer
from capture172 import NAMES, OBSERVERS, a, c, check, digest, read, save, HERE, forecasts, masks
from score138 import reference, matching


def step(row, control, phase, mask):
    """Nested bounds on whether this side of a pair can count."""
    received = row[2]
    check(row[10]==(mask if row[11] else 63))
    if mask!=1<<phase:
        return 'label'
    if row[1]>=control[7]:
        return 'entry'
    limit = min(row[4],row[7],250_000_000,control[7])
    if row[1]+100>=limit:
        return 'resolution'
    if not row[11]:
        return 'absent'
    if received==row[1]:
        return 'tie'
    if received>=limit:
        return 'late'
    check(row[1]<received<limit)
    return 'met'


def stages(x, y):
    reasons = {x,y}
    for tag in ('label','entry','resolution','absent','tie','late','met'):
        if tag in reasons:
            return tag
    raise ValueError('unknown verdict')


def audit(root):
    d, t = forecasts(), read('times172')
    scored = read('score172')
    check(digest(HERE/'times172.json')==scored['time']==scorer.TIME)
    a.c.p.p.provenance(root)
    pair_bins, positions, changes, change_by_position, failures = (defaultdict(Counter) for _ in range(5))
    for i,rec in enumerate(c.model.b.m.source(root)):
        groups = c.c.r.batches(c.model.b.m.incoming(rec))
        refs = reference(rec)
        matches = list(matching(refs,False))
        for case in c.MODES:
            expected = masks(d['entries'][f'r08b/{i}'][1][case][1:])
            for n in a.SIZES:
                tag = f'{case}/{n}'
                archived = a.c.p.p.unpack(t['batches'].pop(f'{tag}/{i}'))
                outcomes = []
                for (_,g),(_,arms) in zip(groups,archived,strict=True):
                    for j,(idx,_,_) in enumerate(g):
                        check(idx==len(outcomes))
                        values = {}
                        for k in OBSERVERS:
                            row = arms[k][1][j]
                            q = refs[idx][3]
                            mask = expected[k][idx]
                            first,second = (step(row,arms[v][1][j],q,mask) for v in (0,4))
                            values[k] = (j,first,second)
                            key = tag+'/'+NAMES[k]
                            positions[key+f'/{j}'][first] += 1
                            failures[key][first+'->'+second] += 1
                        outcomes.append(values)
                check(len(outcomes)==len(refs))
                for q,l,r in matches:
                    history = {}
                    for k in OBSERVERS:
                        j,x,y = outcomes[l][k]
                        p,u,v = outcomes[r][k]
                        history[k] = current = stages(x,u)
                        key = tag+'/'+NAMES[k]
                        for part in ('all',f'q{q}','first' if j==p==0 else 'later'):
                            pair_bins[key+'/'+part][current] += 1
                        if k>1:
                            prev = history[k-1]
                            changes[key][prev+'->'+current] += 1
                            if (prev=='met')!=(current=='met'):
                                change_by_position[key][f'{j}/{p}/'+('gain' if current=='met' else 'loss')] += 1
                        if stages(y,v)=='met':
                            pair_bins[key+'/second']['met'] += 1
    check(not t['batches'])
    for key,cell in failures.items():
        score = scored['scores'][key+'/all']
        check(sum(cell.values())==score['n']==6088)
        check(sum(v for k,v in cell.items() if k.startswith('met->'))==score['primary'])
        check(sum(v for k,v in cell.items() if k.endswith('->met'))==score['second'])
        check(cell['met->met']==score['both'])
        pairs = scored['pairs'][key+'/all']
        current = pair_bins[key+'/all']
        check(sum(current.values())==pairs['n']==328 and current['met']==pairs['primary'])
        check(sum(current[k] for k in ('absent','tie','late','met'))==pairs['room_correct'])
        check(pair_bins[key+'/second']['met']==pairs['second'])
        check(current==pair_bins[key+'/first']+pair_bins[key+'/later'])
    return dict(pairs=pair_bins, positions=positions, changes=changes, change_positions=change_by_position,
                control_swaps=failures, clocks=scorer.TIME, source=digest(HERE/'score172.json'))


if __name__=='__main__':
    save('audit172',audit(Path(sys.argv[1])),sys.argv[2:])
