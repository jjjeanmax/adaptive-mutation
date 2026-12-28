"""Evaluate the frozen arrival-only observer on full and partial histories."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture259 as live
from capture259 import a, check, HERE, prior, sealed, verify_or_write
from score138 import clock, UNIT, LIMIT, reference
from score199 import groups

LOCK = 'fcd82078ae96c27af46edc257ac37cc746f218c731e2afc8386f86d6635e343c'
DEST = HERE/'score259.json'
ARMS = live.ARMS + ('receipt257','group238')


def intervals(rec,refs):
    """Include the routine service line separately, never fill a silent task with it."""
    horizon = clock(rec['observation_end_s'])
    starts = [(clock(e['time_s']),e['state']) for e in rec['truth'] if clock(e['time_s'])<horizon]
    by_task = defaultdict(list)
    for j,row in enumerate(refs):
        by_task[row[7] if row[2]=='agent' else -1].append(j)
    for i,(start,q) in enumerate(starts):
        end = starts[i+1][0] if i+1<len(starts) else horizon
        check(start<end and (not i or q!=starts[i-1][1]))
        yield ('start' if i==0 else 'change'),q,start,end,by_task.pop(i,[])
    yield 'routine',0,0,horizon,by_task.pop(-1,[])
    check(not by_task)


def opportunities(refs,masks,indices,q,start,end,edge):
    deadline = min(end,start+LIMIT*UNIT)
    eligible = [j for j in indices if start <= refs[j][0]<end and (edge or start!=refs[j][0])]
    check(all(refs[j][3]==q for j in eligible))
    present = [j for j in eligible if refs[j][0]<deadline]
    correct = [j for j in present if masks[j]==1<<q]
    usable = [j for j in correct if refs[j][0]<min(refs[j][1],deadline)]
    return dict(n=1,empty=int(not eligible),any_before=int(bool(present)),
                first_correct=int(bool(present) and masks[present[0]]==1<<q),
                some_correct=int(bool(correct)),positive_correct=int(bool(usable)),
                tied_onset=int(any(refs[j][0]==start for j in indices)),
                later_rescue=int(bool(usable) and present[0]!=usable[0]))


def tally(cells,refs,masks,base,rows,pairs,first):
    for j,(r,answer) in enumerate(zip(refs,masks,strict=True)):
        q = r[3]
        tags = ['all',f'q{q}']
        if j in first:
            tags.append('first')
        if j+1<len(rows) and rows[j+1][3]>1:
            tags.append('before_last')
        else:
            tags.append('last')
        for tag in tags:
            cell = cells[tag]
            sealed.s.b.tally(cell,answer,q,base[j])
            cell.update(changed=int(answer!=base[j]),
                        potential=int(r[0]<r[1] and answer==1<<q))
    for phase,x,y,_ in pairs:
        for tag in ('pairs',f'pair_q{phase}'):
            ok = masks[x]==1 and masks[y]==1<<phase
            old = base[x]==1 and base[y]==1<<phase
            cells[tag].update(n=1,correct=int(ok),gain=int(ok and not old),
                              loss=int(old and not ok))


def score(root):
    check(a.c.digest(live.DEST)==LOCK and a.c.digest(prior.DEST)==sealed.LOCK)
    saved = json.loads(live.DEST.read_bytes())
    original = json.loads(prior.DEST.read_bytes())
    check(saved['pins']==live.pins() and saved['arms']==list(live.ARMS))
    calls = defaultdict(lambda:defaultdict(Counter))
    episodes = defaultdict(lambda:defaultdict(Counter))
    per_run = defaultdict(list)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = reference(rec)
        pairs,first = groups(refs)
        spans = list(intervals(rec,refs))
        for mode in live.MODES:
            key = f'{i}/{mode}'
            rows = live.unpack(saved['records'].pop(key))
            earlier = prior.unpack(original['records'].pop(key))
            check(len(rows)==len(earlier)==len(refs))
            base = [r[1] for r in earlier]
            for j,row in enumerate(rows):
                check(row[3]==(1 if not j or refs[j-1][0]!=refs[j][0] else rows[j-1][3]+1))
            for arm,masks in zip(ARMS,(*zip(*(r[:3] for r in rows),strict=True),
                                       base,[r[0] for r in earlier]),strict=True):
                name = mode+'/'+arm
                part = defaultdict(Counter)
                tally(part,refs,masks,base,rows,pairs,first)
                for k,v in part.items():
                    calls[name][k].update(v)
                per_run[name].append([[part[f'q{q}'][key] for key in ('n','correct','excluded')]
                                      for q in range(6)])
                for kind,q,start,end,indices in spans:
                    for side,edge in [('including_ties',True),('strict',False)]:
                        result = opportunities(refs,masks,indices,q,start,end,edge)
                        for tag in ['all',kind,f'{kind}/q{q}']:
                            episodes[name+'/'+side][tag].update(result)
            audit = calls[mode+'/containment']
            for row,ctrl in zip(rows,earlier,strict=True):
                audit['differences']['omitted'] += int(row[1]&ctrl[1]!=ctrl[1])
                audit['differences']['plain_changed_from_238'] += int(row[2]!=ctrl[0])
    check(not saved['records'] and not original['records'])
    passed = {}
    for key,runs in per_run.items():
        full = [run for run in runs if all(n for n,_,_ in run)]
        check(len(full)==4 and calls[key]['all']['n']==6088 and calls[key]['first']['n']==93)
        check(episodes[key+'/strict']['change']['n']==108)
        passed[key] = sum(all(5*h>=4*n and n>=20*lost for n,h,lost in run) for run in full)
    return dict(calls=calls,full_pass_without_time=passed,per_run_n_h_e=per_run,
                episodes=episodes,script=a.c.digest(Path(__file__)),seal=LOCK,
                primary_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
