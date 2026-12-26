"""Evaluate the frozen alternatives and the clock ceiling independently."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict202 as p
from predict202 import b, check, digest, HERE, c, archives, save, MODES, TRIALS, NAMES
import score201c as probe
from phase_request_read_history import LIMIT, widen

SEAL = '7ff1882d8946c5521b5f3b49504cc9298421a8945edbe8e01eee0c9693ef7847'


def clocks(stamp, comparison):
    ordered, start, _, issued, _, use, _ = stamp
    old_order, old_start, _, _, _, old_use, _ = comparison
    check(list(stamp)==sorted(stamp) and list(comparison)==sorted(comparison))
    bound = min(LIMIT,old_use-old_order)
    check(start<=issued and old_use>old_start)
    ceiling = start-ordered < bound and start<use
    paired = issued-ordered < bound and issued<use
    actual = issued-start < min(LIMIT,old_use-old_start) and issued<use
    check(not paired or ceiling)
    return dict(n=1, ceiling=int(ceiling),strict=int(paired),actual=int(actual),
                late_at_start=int(start-ordered>=LIMIT),budget=int(start-ordered>=bound),
                missed_after=int(ceiling and not paired))


def timing():
    check(digest(HERE/'live201c.json')==probe.SEAL)
    data = c.read('live201c')
    check(data['pins']==probe.live.pins() and len(data['groups'])==64)
    totals = defaultdict(Counter)
    for run in data['groups']:
        ctrl,seq = dict(run)[0],dict(run)[1]
        for j,(baseline,test) in enumerate(zip(ctrl,seq,strict=True)):
            check(baseline[:2]==test[:2] and baseline[2][1]==test[2][1])
            v = clocks(test[2][0],baseline[2][0])
            for k in ('all','size/'+str(test[2][1]),'position/'+str(j)):
                totals[k].update(v)
    check(totals['all']['n']==256 and totals['all']['strict']==71
          and totals['all']['actual']==84)
    return totals


def ordinary(data, names=NAMES, trials=TRIALS):
    src = c.read('live201')['records']
    counts = defaultdict(Counter)
    check(set(data)==set(trials) and len(src)==128)
    for trial,logs in data.items():
        new = trial.endswith('_new')
        for seq,obs,original in zip(src,logs,data['original'],strict=True):
            check(len(obs)==len(seq)==4)
            if new:
                check(obs==original)
            for k,name in enumerate(names):
                errors = False
                cell = counts[f'{trial}/{name}']
                for j,((_,_,_,run),(mask,flag)) in enumerate(zip(seq,obs,strict=True)):
                    if trial=='original' or new:
                        check(mask==run[9])
                    proposal = widen(mask,bool(flag & (1<<k)))
                    bad = not proposal&1
                    errors |= bad
                    cell.update(n=1, q0=int(proposal==1), excluded=int(bad),
                                q1=int(proposal==2), ambiguous=int(proposal.bit_count()!=1),
                                last=int(j==3 and bad), expanded=int(mask!=proposal))
                cell.update(tasks=1, alarm=int(errors))
    check(counts['original/base']['excluded']==160 and counts['original/base']['last']==96)
    return counts


def measure(folder,root,records, names=NAMES):
    before = c.read('score200b')
    totals = defaultdict(lambda:defaultdict(Counter))
    for part,key,rec,raw,modes in p.archives_with_forecasts(folder,root):
        n,jobs = records.pop(key)
        check(n==len(raw))
        marks = dict(jobs)
        check(len(marks)==len(jobs) and
              set(marks)=={j for j in range(n) if any(2 in v[j] for v in modes.values())})
        matched,first = [],{}
        if part=='r08b':
            refs = b.reference(rec)
            labels = [r[3] for r in refs]
            matched,_ = b.groups(refs)
            first = b.firsts(rec,refs)
        else:
            fields,labels,_ = archives.frozen.c.model.w.p.assigned(rec)
            check(fields==raw)
        check(len(labels)==n)
        for mode,base in modes.items():
            for k,name in enumerate(names):
                cell = totals[f'{part}/{mode}/{name}']
                decisions = list(base)
                for j,flag in marks.items():
                    if flag & (1<<k):
                        decisions[j] = tuple(widen(m, True) for m in base[j])
                for j,(q,(a,d)) in enumerate(zip(labels,decisions,strict=True)):
                    for label in ('all',f'q{q}'):
                        b.add(cell[label],q,a,d)
                    if j in first:
                        b.add(cell[f'first_q{q}'],q,a,d)
                    if base[j]!=(a,d):
                        check(a|base[j][0]==a and d|base[j][1]==d)
                        cell['changes'].update(n=1,lost=int(base[j][0]==1<<q and a!=1<<q),
                               restored=int(not base[j][0]&(1<<q) and bool(a&(1<<q))))
                for phase,x,y,_ in matched:
                    v = dict(n=1,correct=b.both(decisions,x,y,phase,False),
                             worst=b.both(decisions,x,y,phase,True),
                             excluded=int(not decisions[x][0]&decisions[x][1]&1 or
                                          not decisions[y][0]&decisions[y][1]&(1<<phase)))
                    cell['pairs'].update(v)
                    cell[f'pair_q{phase}'].update(v)
    check(not records)
    for tag,cell in totals.items():
        part,mode,name = tag.split('/')
        reference = f'{part}/{mode}/agreed'
        if name=='base':
            for field,v in cell.items():
                if field=='pairs':
                    check(v==before['pairs'][reference]['all'])
                elif not field.startswith('pair_'):
                    check(all(before['counts'][reference][field][k]==x for k,x in v.items()))
        target = cell['q1']
        minimum = (4*target['n']+4)//5
        cell['q1_deficit'] = max(0,minimum-target['correct'])
        cell['q1_adverse_deficit'] = max(0,minimum-target['worst'])
        cell['gates'] = b.gates(cell)
    return totals


def evaluate(folder,root, *, spec=p, stem='sealed202', seal=SEAL):
    check(digest(HERE/(stem+'.json'))==seal)
    fixed = c.read(stem)
    check(fixed['pins']==spec.pins() and fixed['names']==list(spec.NAMES))
    out = ordinary(fixed['ordinary'], spec.NAMES, spec.TRIALS)
    deadline = timing()
    totals = measure(folder,root,fixed['records'], spec.NAMES)
    gates = {}
    for name in spec.NAMES:
        no_errors = all(out[f'{trial}/{name}']['excluded']==0 for trial in spec.TRIALS)
        by_phase = all(all(v['gates']) for key,v in totals.items() if key.endswith('/'+name))
        retained = all(totals[f'r08b/{mode}/{name}']['first_q1']['correct']>=
                       totals[f'r08b/{mode}/base']['first_q1']['correct'] for mode in MODES)
        gates[name] = dict(no_errors=no_errors,retained=retained,by_phase=by_phase,
                           before_external=no_errors and retained and by_phase)
    return dict(seal=seal, timing201c=deadline, ordinary=out, archives=totals, conditions=gates,
                external_incidents=None, live_delivery=None)


if __name__ == '__main__':
    save('score202',evaluate(*map(Path,sys.argv[1:3])),sys.argv[3:])
