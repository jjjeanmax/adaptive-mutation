"""Evaluate the sealed shift channels. Labels and future assignments live here."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture243 as c
from capture243 import HERE, MODES, ARMS, PARTS, check, unpack, verify_or_write
import score242 as previous
from score242 import old, PAUSE

LOCK = '9efd770544c44ba31b6da7bcd2f5cda3623cda411837d983d04d7122bd96b166'
OUT = HERE/'score243.json'
ALL_ARMS = ('reset', *ARMS)
VIEWS = ('registered','prior','ordered')


def load():
    check(c.old.a.c.digest(c.OUT)==LOCK)
    saved = json.loads(c.OUT.read_bytes())
    check(saved['pins']==c.pins() and saved['prefixes']==72)
    check(saved['delivery'] is saved['corporate'] is None)
    return saved


def label(ref, order, view):
    if view == 'prior' or (view == 'ordered' and order == 'before'):
        return ref[4]
    check(view in VIEWS)
    return ref[3]


def transfer_report(saved, folder):
    report = {}
    for part in PARTS:
        totals = defaultdict(Counter)
        inputs = list(c.transfer.a.source(folder,part))
        for mode in MODES:
            for rec,record in zip(inputs,saved[part][mode],strict=True):
                refs = c.transfer.a.ARCH.p.targets(rec)
                data = unpack(record)
                check(len(data)==4*len(refs))
                j = 0
                for stamp,index,_,_ in c.transfer.timed(rec):
                    if index is None:
                        continue
                    lane,phase = refs[index]
                    status,*masks = data[j:j+4]
                    j += 4
                    check(status in (0,1,2))
                    if status != 2:
                        check(masks==[63]*3)
                    counts = totals[mode+'/coverage']
                    counts.update(n=1,possible=int(status!=0),certain=int(status==2),
                                  unknown_owner=int(lane is None and status==2))
                    if status==1:
                        tag = 'unassigned' if lane is None else 'q'+str(phase if lane else 0)
                        totals[mode+'/possible_only'].update(n=1,unknown=1,**{tag:1})
                    if status!=2:
                        continue
                    for arm,mask in zip(ARMS,masks,strict=True):
                        check(mask in (1,2,3,63))
                        # The frozen bitwise union 3 records two conflicting
                        # singletons. Under PLAN243 disagreement cannot narrow
                        # the set. Report that conflict before applying policy.
                        if mask==3:
                            totals[mode+'/'+arm].update(disagreement=1)
                            mask = 63
                        if lane is None:
                            totals[mode+'/'+arm].update(unresolved_single=int(mask!=63))
                            continue
                        q = phase if lane else 0
                        result = dict(n=1,right=int(mask==1<<q),excluded=int(not mask & 1<<q),
                                      unknown=int(mask==63))
                        totals[mode+'/'+arm].update(result)
                        totals[mode+'/'+arm+'/q'+str(q)].update(result)
                check(j==len(data))
        for mode in MODES:
            cov = totals[mode+'/coverage']
            check(cov['n']==c.transfer.a.N[part])
            for arm in ARMS:
                cell = totals[mode+'/'+arm]
                check(cell['n']+cov['unknown_owner']==cov['certain'])
                check(cell['right']+cell['excluded']+cell['unknown']==cell['n'])
        report[part] = totals
    return report


def transition_sets(rec, refs, pause):
    timing = old.edge.order.ordering(rec)
    cases = list(old.edge.cases(rec,refs,Counter()))
    matched = Counter()
    following = []
    heads = []
    for change,h,_ in cases:
        heads.append((change.phase,h['same_strict']))
        tied = [idx for idx in h['same_inclusive']
                if idx in pause and refs[idx][5] and refs[idx][3]==1]
        if tied:
            matched.update(tied)
            following.append(h['same_strict'])
    check(matched==Counter(i for i in pause if refs[i][3]==1))
    return timing, heads, following


def audit(root, folder):
    saved = load()
    base = previous.load()
    old.edge.order.provenance(root)
    states = defaultdict(lambda:defaultdict(Counter))
    all_rows = defaultdict(list)
    for i,rec in enumerate(c.old.h.f.m.source(root)):
        refs = old.reference(rec)
        owners = old.b.schedule(rec['clients'])
        expected = [1+owners[e['request_id']] for e in rec['events'] if old.edge.p.direct(e)]
        pairs,_ = old.groups(refs)
        for mode in MODES:
            k = f'{mode}/control/{i}'
            blob, tags = map(unpack,base['records'][k])
            raw = unpack(saved['r08b'][k])
            check(len(raw)==3*len(tags)==3*len(refs))
            pause = {j for j,t in enumerate(tags) if c.old.TAGS[t] in PAUSE}
            order, heads, first = transition_sets(rec, refs, pause)
            control = old.decode(blob)
            for column,arm in enumerate(ALL_ARMS):
                name = mode+'/'+arm
                stats = states[name]
                altered = bytearray(blob)
                if column:
                    altered[0::4] = raw[column-1::3]
                rows = old.decode(altered)
                runs = old.compare(altered,refs,expected,heads,pairs,set(),
                                   control)
                # 'key' and 'missing' in compare240 belong to that earlier study.
                # Here 'changed' means different from reset. No former key audit.
                runs.pop('unconfirmed_key')
                all_rows[name].append(runs)
                for j,(row,ref,expect,tag) in enumerate(zip(rows,refs,expected,tags,strict=True)):
                    diff = row[0]!=control[j][0]
                    if diff:
                        check(j in pause and c.old.TAGS[tag]=='renewed'
                              and row[3]==expect and control[j][0]==63)
                    if c.old.TAGS[tag]=='first':
                        check(row[0]==63)
                        stats['first'].update(n=1)
                    if j not in pause:
                        continue
                    for view in VIEWS:
                        q = label(ref,order[j],view)
                        e = old.cell(row,expect,q)
                        stats[view].update(e)
                        stats[view+'/q'+str(q)].update(e)
                    if ref[3]==1:
                        stats['boundary'].update(n=1,**{order[j]:1},
                            old_zero=int(ref[4]==0), tied=int(ref[5]),
                            positive=int(ref[1]>ref[0]), equal_return=int(ref[9]==ref[0]))
                    if diff:
                        stats['delta'].update(n=1,positive=int(ref[1]>ref[0]),
                                              tied=int(ref[5]))
                for group in first:
                    st = stats['following']
                    st.update(changes=1)
                    if not group:
                        continue
                    check(all(refs[j][3]==1 and not refs[j][5] for j in group))
                    right = all(rows[j][0]==2 and rows[j][3]==expected[j] for j in group)
                    room = all(refs[j][1]>refs[j][0] for j in group)
                    st.update(available=1,linked=int(right),room=int(room),
                              linked_room=int(right and room),
                              excluded=int(any(not rows[j][0]&2 for j in group)))
    pooled = {}
    for key, runs in all_rows.items():
        phases = [old.joined(r['phases'][q] for r in runs) for q in range(6)]
        full = [i for i,r in enumerate(runs) if all(x['n'] for x in r['phases'])]
        check(full==[4,5,10,11])
        passed = [i for i in full if all(old.meets(x,True) for x in runs[i]['phases'])]
        pooled[key] = dict(phases=phases, passed=passed, **{
            k:old.joined(r[k] for r in runs) for k in ('total','first','tied','changed')})
        t = states[key]
        check(t['registered']['n']==120 and t['boundary']['n']==17)
        check(t['first']['n']==23 and t['following']['changes']==14)
        check(t['boundary']['before']==14 and t['boundary']['after']==3)
        check(pooled[key]['total']['n']==6088 and pooled[key]['total']['pairs']==524)
    return dict(program=c.old.a.c.digest(Path(__file__)), forecasts=LOCK,
                runs=all_rows, totals=pooled, pause=states, sqlite=saved['sqlite'],
                corporate=None, delivery=None, transfer=transfer_report(saved['transfer'],folder))


if __name__ == '__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,audit(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
