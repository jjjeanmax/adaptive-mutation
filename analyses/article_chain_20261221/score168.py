"""Join the frozen masks to scenario phases, and test sensitivity to clock scaling."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from capture168t import c, forecasts, PIN, HERE, check, digest, read, save
from capture168 import NAMES, MODES, recover, model, r
from score160 import row, quality, changes, timing, chronology, reference, matching, external, compare


def tally(cell, value, q, baseline):
    row(cell, value, q)
    truth = 1 << q
    cell.update(false_quiet=int(value == 1 and q != 0),
                rescued=int(bool(value & truth) and not baseline & truth),
                introduced=int(not value & truth and bool(baseline & truth)),
                gain=int(baseline != truth and value == truth),
                loss=int(baseline == truth and value != truth))


def clock_test(groups, lost, labels, fixed, cells):
    for num, den in ((1,2),(2,1)):
        times = [(t*num//den,g) for t,g in groups]
        check(all(t<u for (t,_),(u,_) in zip(times,times[1:])))
        values = c.replay(times,lost)
        tag = 'half' if den == 2 else 'double'
        for j,(value, q) in enumerate(zip(values,labels,strict=True)):
            check((value.reserve,value.history)==(fixed['reserve'][j],fixed['history'][j]))
            for k in ('all',f'q{q}'):
                tally(cells[tag][k],value.chosen,q,fixed['chosen'][j])


def score(folder, root):
    d, prior, benchmark = forecasts(), read('sealed167'), read('score167')
    check(digest(HERE / 'sealed167.json')==c.PIN==benchmark['seal'])
    chronology.provenance(root)
    scores, pairs, trans = (defaultdict(lambda:defaultdict(Counter)) for _ in range(3))
    delays = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    clock = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    per_run, missing, unbound = {},Counter(),Counter()
    for part in ('r08b','test','r06'):
        cases = model.b.m.source(root) if part=='r08b' else model.partition(folder,part)
        for i, record in enumerate(cases):
            key = f'{part}/{i}'
            n, entries = d['entries'].pop(key)
            m, earlier = prior['entries'].pop(key)
            check(n==m)
            unbound[part] += n
            if part=='r08b':
                refs = reference(record)
                intervals = list(timing.segments(record, refs, Counter()))
                matched = list(matching(refs,False))
                labels = [x[3] for x in refs]
                ordered = [x[4] if tag=='before' else x[3] for tag,x in
                           zip(chronology.ordering(record),refs,strict=True)]
                groups = r.batches(model.b.m.incoming(record))
            else:
                _,labels,gaps = model.b.conditional(record)
                check(n==gaps)
            for case in MODES:
                count,*trace = entries[case]
                lost = {j for j,b in enumerate(r.losses(len(labels),case,i)) if b}
                check(len(lost)==count==earlier[case][0])
                missing[part+'/'+case] += count
                output = dict(zip(NAMES,recover(trace,len(NAMES)),strict=True))
                bound,_,stable = recover(earlier[case][1:],3)
                check(len(stable)==len(labels))
                if part=='r08b':
                    clock_test(groups,lost,labels,output,clock[case])
                for name, values in output.items():
                    tag = case+'/'+name
                    check(len(values)==len(labels))
                    cells = scores[part+'/'+tag]
                    run = Counter()
                    for j,(q,value) in enumerate(zip(labels,values,strict=True)):
                        if j in lost:
                            check(value==63)
                        for k in ('all',f'q{q}'):
                            tally(cells[k],value,q,stable[j])
                            if part=='r08b':
                                alt = 'ties' if refs[j][5] else 'outside'
                                tally(scores[alt+'/'+tag][k],value,q,output['history'][j])
                                if k=='all':
                                    tally(scores['order/'+tag][k],value,ordered[j],stable[j])
                                else:
                                    tally(scores['order/'+tag][f'q{ordered[j]}'],value,ordered[j],stable[j])
                        if part=='r08b':
                            row(run,value,q)
                    if part!='r08b':
                        continue
                    changes(intervals,refs,values,trans[tag],delays[tag])
                    for phase,left,right in matched:
                        check(labels[left]==0 and labels[right]==phase)
                        ok = values[left]==1 and values[right]==1<<phase
                        for k in ('all', f'q{phase}'):
                            pairs[tag][k].update(n=1,right=int(ok),excluded=int(
                                not values[left]&1 or not values[right]&(1<<phase)))
                        run['pairs']+=int(ok)
                    per_run[f'{i}/{tag}'] = run
    check(not d['entries'] and not prior['entries'] and unbound==benchmark['unbound']
          and missing==benchmark['missing'])
    comparisons = {}
    for case in MODES:
        for name in NAMES:
            k = f'{case}/{name}'
            check(pairs[k]['all']['n']==328 and trans[k]['all']['changes']==108)
            for control in ('bound','stable'):
                ref = case+'/'+control
                comparisons[k+'/'+control] = compare(benchmark['scores']['r08b/'+ref],
                    scores['r08b/'+k],benchmark['pairs'][ref],pairs[k])
            for source in ('r08b','test','r06','order'):
                left = benchmark['scores'][source+'/'+case+'/stable']
                for label,row1 in scores[source+'/'+k].items():
                    row0 = left[label]
                    check(row1['right']==row0['right']+row1['gain']-row1['loss'])
                    check(row1['excluded']==row0['excluded']+row1['introduced']-row1['rescued'])
                    check(row1['total']==row0['total']==row1['right']+row1['unknown']+row1['excluded'])
            check(scores['outside/'+k]['all']['total']==5950 and scores['ties/'+k]['all']['total']==138)
    controls = {case:external({part:[v[case][1:] for v in seq]
                         for part,seq in d['external'].items()},NAMES) for case in MODES}
    return dict(pins={p.name:digest(p) for p in (Path(__file__),HERE/'score160.py',
                HERE/'score167.json')}, seal=PIN, scores=scores,pairs=pairs,
                transitions=trans, comparisons=comparisons, per_run=per_run,
                clock=clock, external=controls, missing=missing, unbound=unbound,
                without_deadline={k:quality(v) for k,v in scores.items()
                                  if k.split('/')[0] in ('r08b','order','test','r06')},
                corporate_validation=None)


if __name__ == '__main__':
    save('score168',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
