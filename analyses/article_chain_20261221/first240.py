"""First observations for r08b phase changes. Conditional replay, no original use clock.

Predict for every request before reading the reference. Reproduce earlier
seals, then join the reference. Re-run each selected group from a physically
shortened prefix to check that no selected output needs its return or suffix.
Only anonymous counts and digests leave the process.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import verify239 as v
from verify239 import HERE, MODES, check, p, verify_or_write
import handover144 as h
import reference_order146 as order
from score138 import reference, clock
from score199 import groups

DEST = HERE/'first240.json'
LOCK239 = '20c05018db606a09f6144b51fd146f72ef82928d20cb4f153838e875c113392c'
ARMS = ('key238','absent239')
VIEWS = ('inclusive','interior','same_inclusive','same_strict','same_ordered')
digest = v.a.c.digest


def forecast(rec, i, mode, stop=None):
    """Reusable projection with all dispatch, task, role and label fields removed."""
    model = v.DispatchModel(json.loads(v.f.MODEL.read_bytes()))
    history = p.prefix(rec,i,mode,model,stop_before_close=stop)
    anonymous = v.replay(rec,i,mode,stop)
    columns = []
    for (at,arms),(t,replies) in zip(history,anonymous,strict=True):
        check(at==t)
        pairs,lanes = arms[p.ARMS.index('trusted_previous_key')]
        columns.extend((at,key,missing,lane>=0) for key,missing,lane
                       in zip(pairs,replies,lanes,strict=True))
    return columns


def freeze(root):
    columns = {}
    for i,rec in enumerate(v.f.m.source(root)):
        visible = v.observations(rec)
        for mode in MODES:
            columns[i,mode] = forecast(visible,i,mode)
    check(len(columns)==24)
    pins = {}
    for mode in MODES:
        for index,name in enumerate(ARMS,1):
            pairs = [row[index] for i in range(12) for row in columns[i,mode]]
            check(len(pairs)==6088)
            pins[mode+'/'+name] = v.a.pin(bytes(m for pair in pairs for m in pair))
    check(digest(p.DEST)==v.PRIOR and digest(v.DEST)==LOCK239)
    old = json.loads(p.DEST.read_bytes())
    recent = json.loads(v.DEST.read_bytes())
    base,sealed = p.h.s.load(),p.h.u.load()
    for mode in MODES:
        check(pins[mode+'/absent239']==recent['mask_digests'][mode])
        for i in range(12):
            _,key = p.h.targets(f'{i}/{mode}',base,sealed)
            check([x[1] for x in columns[i,mode]]==key)
    return columns,pins,old,recent


def select(refs, tags, change, entire):
    """Build candidates separately for each denominator, before looking at masks."""
    inside = change.calls
    strict = tuple(j for j in entire if refs[j][0]>change.start)
    return dict(inclusive=tuple(entire), interior=strict, same_inclusive=inside,
                same_strict=tuple(j for j in inside if refs[j][0]>change.start),
                same_ordered=tuple(j for j in inside if tags[j]!='before'))


def earliest(refs, candidates):
    if not candidates:
        return ()
    time = refs[candidates[0]][0]
    return tuple(k for k in candidates if refs[k][0]==time)


def cases(rec, refs, counts):
    tags = order.ordering(rec)
    ledger = defaultdict(list)
    reordered = defaultdict(list)
    episodes = [(clock(e['started_s']),clock(e['ended_s'])) for e in rec['episodes']]
    for k,row in enumerate(refs):
        if row[2]=='agent':
            ledger[row[7]].append(k)
            reordered[row[7]-int(tags[k]=='before')].append(k)
    historical = set()
    for j,change in enumerate(h.segments(rec,refs,counts),1):
        chosen = select(refs,tags,change,ledger[j])
        check(tuple(chosen)==VIEWS)
        first = {name:earliest(refs,rows) for name,rows in chosen.items()}
        # A call tied to the NEXT transition might actually precede it.
        # Reassign all ties and check that none changes this first group.
        end, = [b for a,b in episodes if a<=change.start<=b]
        ordered = [k for k in reordered[j] if refs[k][-1]<=end]
        check(first['same_ordered']==earliest(refs,ordered))
        counts['overlap_first'] += int(bool(first['interior']) and
                                      first['inclusive'][0]==first['interior'][0])
        counts['after_edge'] += int(bool(first['interior']) and
                                   first['inclusive'][0]!=first['interior'][0])
        if first['interior']:
            historical.add(first['interior'][0])
        yield change,first,tags
    check(historical==groups(refs)[1])


def timing(refs, head, start):
    """Only room in the archive. No receipt or use by the actual consumer."""
    at = refs[head[0]][0]
    check(start<=at and all(refs[k][0]==at for k in head))
    within = at-start < h.WINDOW
    slack = within and all(at<refs[k][1] for k in head)
    return within,slack


def score(masks, q, within, slack):
    bit = 1 << q
    first = masks[0]
    right = first==bit
    all_right = all(m==bit for m in masks)
    return dict(correct=int(right),excluded=int(not first & bit),
                wrong_single=int(not right and first.bit_count()==1),unknown=int(first==63),
                all_correct=int(all_right),any_excluded=int(any(not m & bit for m in masks)),
                all_within=int(all_right and within),all_slack=int(all_right and slack))


def group_stats(refs, tags, change, head):
    stats = Counter(changes=1)
    if not head:
        stats['missing'] = 1
        return stats
    j = head[0]
    within,slack = timing(refs,head,change.start)
    check(all(refs[k][3]==change.phase for k in head))
    stats.update(n=1, ties=int(len(head)>1), edge=int(refs[j][5]),
                 old_first=int(tags[j]=='before'), other_episode=int(j not in change.calls),
                 within=int(within), slack=int(slack), previous=int(change.prior is not None))
    return stats


def compare(rows, refs, change, head):
    if not head:
        return Counter()
    j = head[0]
    within,slack = timing(refs,head,change.start)
    out = Counter(key=int(rows[j][3]))
    for a,name in enumerate(ARMS,1):
        masks = [rows[k][a][0] for k in head]
        cell = score(masks,change.phase,within,slack)
        if refs[j][5]:
            before = 1<<refs[j][4]
            out.update({name+'_edge_new':cell['correct'],name+'_edge_old':int(masks[0]==before),
                        name+'_edge_new_excluded':cell['excluded'],
                        name+'_edge_old_excluded':int(not masks[0] & before),
                        name+'_edge_covers_both':int(bool(masks[0] & before) and
                                                       not cell['excluded'])})
        out.update({name+'_'+k:x for k,x in cell.items()})
    return out


def check_cuts(rec,i,mode,columns,cut_points):
    """Every selected group is tested with its current outcomes physically absent."""
    visible = v.observations(rec)
    times = sorted({columns[j][0] for j in cut_points})
    for at in times:
        shorter = p.truncated(visible,at)
        early = forecast(shorter,i,mode,at)
        check(early==[row for row in columns if row[0]<=at])
    return len(times)


def summarize(panels):
    combined = {}
    for key,phases in panels.items():
        total = v.combine(phases)
        check(total['changes']==108 and total['n']+total['missing']==108)
        combined[key] = dict(phases=phases,totals=total)
    return combined


def audit(root):
    columns,pins,old,recent = freeze(root)
    order.provenance(root)
    counts,controls = Counter(),defaultdict(Counter)
    panels = defaultdict(lambda:[Counter() for q in range(6)])
    for i,rec in enumerate(v.f.m.source(root)):
        refs = reference(rec)
        batch = list(cases(rec,refs,counts))
        cut_points = set()
        for change,heads,tags in batch:
            for view,head in heads.items():
                cut_points.update(head)
                panels[view][change.phase].update(group_stats(refs,tags,change,head))
                for mode in MODES:
                    cell = compare(columns[i,mode],refs,change,head)
                    panels[view+'/'+mode][change.phase].update(cell)
                    panels[view+'/'+mode][change.phase].update(changes=1,n=int(bool(head)),
                                                               missing=int(not head))
        for mode in MODES:
            held = columns.pop((i,mode))
            events = [e for e in rec['events'] if p.direct(e)]
            for row,ref,event in zip(held,refs,events,strict=True):
                check(row[0]==p.stamp(event) and ref[0]==clock(event['received_s']))
                if not row[3]:
                    controls[mode].update(unconfirmed=1, key_all=int(row[1][0]==63),
                                          absent_all=int(row[2][0]==63))
            controls[mode].update(cuts=check_cuts(rec,i,mode,held,cut_points))
    check(not columns)
    results = summarize(panels)
    for mode in MODES:
        interior = results['interior/'+mode]['phases']
        comparison = (old['summary'][mode+'/trusted_previous_key'],
                      recent['summary'][mode])
        for method,saved in zip(ARMS,comparison,strict=True):
            for row,prior in zip(interior,saved['phases'],strict=True):
                check(row[method+'_correct']==prior['first'])
    check(counts['recorded']==116 and counts['outside_horizon']==8 and counts['changes']==108)
    check(results['inclusive']['totals']['edge']==98)
    check([results[x]['totals']['n'] for x in VIEWS]==[106,93,105,90,90])
    paths = [Path(__file__),Path(v.__file__),Path(p.__file__),
             Path(order.__file__),Path(h.__file__),HERE/'score138.py',HERE/'score199.py']
    return dict(pins={x.name:digest(x) for x in paths},prefix238=v.PRIOR,verify239=LOCK239,
                masks=pins,changes=counts,controls=controls,results=results,
                original_timeliness=None,independent_owner=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
