"""Post-hoc sensitivity to tied transitions. Never feed order or labels to inference."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score246 as s
import reference_order146 as order
from score246 import HERE, a, ARMS, MODES, check, verify_or_write, cap, groups, reference

OUT = HERE/'audit246.json'


def measure(refs, tags, rows, col, pairs):
    cell = Counter()
    details = Counter()
    counts = defaultdict(Counter)
    changes = []
    for j,(r,tag,row) in enumerate(zip(refs,tags,rows,strict=True)):
        start,end,actor,q,prior = r[:5]
        check(tag in ('before','after','apart'))
        check(tag=='apart' or (actor=='agent' and r[5]))
        base,answer = row[0], row[col]
        ordered = prior if tag=='before' else q
        if base!=answer:
            changes.append([j,actor,tag,q,ordered,end-start,base,answer])
            details[f'{actor}/{tag}/q{q}/q{ordered}'] += 1
        for kind,phase in (('primary',q),('ordered',ordered)):
            mask = 1<<phase
            correct,excluded = int(answer==mask),int(not answer&mask)
            counts[f'{kind}/q{phase}'].update(n=1,correct=correct,excluded=excluded)
            cell.update({f'{kind}_correct':correct,f'{kind}_excluded':excluded})
            if answer!=base:
                new = excluded-int(not base&mask)
                gain = correct-int(base==mask)
                cell.update({f'{kind}_extra':new, f'{kind}_gain':gain,
                             f'{kind}_gain_with_window':gain*int(end>start),
                             f'{kind}_extra_with_window':new*int(end>start)})
    for view in ('primary','ordered'):
        records = [counts[f'{view}/q{q}'] for q in range(6)]
        full = all(c['n']>0 for c in records)
        ok = full and all(5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n'] for c in records)
        cell.update({view+'_full':int(full),view+'_passed':int(ok)})
    for q,left,right,_ in pairs:
        if q==3:
            cell.update(pair3=1,positive_sides=sum(refs[j][1]>refs[j][0] for j in (left,right)),
                        both_correct=int(rows[left][col]==1 and rows[right][col]==8))
    return dict(totals=cell,transitions=details,phases=counts,changes=changes)


def audit(root):
    order.provenance(root)
    data = s.sealed()
    runs = defaultdict(list)
    totals,transitions = defaultdict(Counter),defaultdict(Counter)
    time = Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs,tags = reference(rec),order.ordering(rec)
        time.update(tags)
        pairs,_ = groups(refs)
        for mode in MODES:
            rows = cap.unpack(data['records'][f'r08b/{i}/{mode}'])
            for col,arm in enumerate(ARMS):
                name = mode+'/'+arm
                line = measure(refs,tags,rows,col,pairs)
                runs[name].append(line)
                totals[name].update(line['totals'])
                transitions[name].update(line['transitions'])
    check(sum(time.values())==6088 and all(len(v)==12 for v in runs.values()))
    return dict(seal=s.LOCK,script=a.c.digest(Path(__file__)),
                order_source=a.c.digest(Path(order.__file__)),timing=time,
                totals=totals,transitions=transitions,runs=runs,delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(OUT,audit(Path(sys.argv[1])),len(sys.argv)==3))
