"""Adjudicate fixed sets. No real-time claims are made here."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

from capture173t import forecasts, PIN, HERE, check, digest, read, save, c, driver
from capture173 import NAMES, MODES, recover, model
from capture168 import r
from score169 import account, paired, decision
from score168 import quality, changes, timing, chronology, reference, matching, tally


def scale(groups, lost, labels, fixed, cells):
    for num, den in ((1,2),(2,1)):
        times = [(t*num//den,g) for t,g in groups]
        check(all(t<u for (t,_),(u,_) in zip(times,times[1:])))
        values = c.replay(times,lost)
        tag = 'half' if den == 2 else 'double'
        for j,(value, q) in enumerate(zip(values,labels,strict=True)):
            for name in NAMES:
                account(cells[tag+'/'+name],getattr(value,name),q,fixed[name][j])


def audit_row(cell, earlier):
    check(cell['total']==earlier['total']==cell['right']+cell['excluded']+cell['unknown'])
    check(cell['right']==earlier['right']+cell['gain']-cell['loss'])
    check(cell['excluded']==earlier['excluded']+cell['introduced']-cell['rescued'])
    check(not cell['loss'] and not cell['rescued'])


def score(folder, root):
    d, prior, benchmark = forecasts(), driver.forecasts(), read('score171')
    check(d['parent']==driver.PIN==benchmark['seal'])
    chronology.provenance(root)
    scores,pairs,trans,hidden = (defaultdict(lambda:defaultdict(Counter)) for _ in range(4))
    delays = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    clock = defaultdict(lambda:defaultdict(lambda:defaultdict(Counter)))
    per_run, missing, unbound = {},Counter(),Counter()
    for part in ('r08b','test','r06'):
        cases = model.b.m.source(root) if part=='r08b' else model.partition(folder,part)
        for i, record in enumerate(cases):
            key = f'{part}/{i}'
            n, entries = d['entries'].pop(key)
            m, earlier = prior['entries'].pop(key)
            check(n==m and set(entries)==set(MODES))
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
                base,_,restored = recover(earlier[case][1:],3)
                check(base==output['base'] and len(base)==len(labels))
                if part=='r08b':
                    scale(groups,lost,labels,output,clock[case])
                for name, values in output.items():
                    tag = case+'/'+name
                    cells = scores[part+'/'+tag]
                    run = Counter()
                    for j,(q,value) in enumerate(zip(labels,values,strict=True)):
                        if j in lost:
                            check(base[j]==63 and restored[j]==output['missing_only'][j]
                                  and output['chosen'][j] in (63,restored[j]))
                            account(hidden[part+'/'+tag],value,q,base[j])
                        else:
                            check(value==base[j])
                        account(cells,value,q,base[j])
                        tally(run,value,q,base[j])
                        if part=='r08b':
                            alt = 'ties' if refs[j][5] else 'outside'
                            account(scores[alt+'/'+tag],value,q,base[j])
                            account(scores['order/'+tag],value,ordered[j],base[j])
                    if part=='r08b':
                        changes(intervals,refs,values,trans[tag],delays[tag])
                        paired(pairs[tag],matched,labels,values)
                        run['pairs'] = sum(values[l]==1 and values[h]==1<<q for q,l,h in matched)
                    per_run[f'{key}/{tag}'] = run
    check(not d['entries'] and not prior['entries'] and unbound==benchmark['unbound']
          and missing==benchmark['missing'])
    comparisons = {}
    for case in MODES:
        ref = case+'/base'
        check(pairs[ref]==benchmark['pairs'][case+'/base'])
        for name in NAMES:
            k = f'{case}/{name}'
            check(pairs[k]['all']['n']==328 and trans[k]['all']['changes']==108)
            comparisons[k] = decision(scores['r08b/'+ref],scores['r08b/'+k],pairs[ref],pairs[k])
            for source in ('r08b','test','r06','order','outside','ties'):
                left = benchmark['scores'][source+'/'+case+'/base']
                for label,row in scores[source+'/'+k].items():
                    audit_row(row,left[label])
            check(scores['outside/'+k]['all']['total']==5950 and scores['ties/'+k]['all']['total']==138)
    return dict(pins={p.name:digest(p) for p in (Path(__file__),HERE/'score160.py',
                HERE/'score168.py',HERE/'score169.py',HERE/'score171.json')},
                seal=PIN,scores=scores,pairs=pairs,hidden=hidden,
                transitions=trans, comparisons=comparisons, per_run=per_run,
                clock=clock, external=benchmark['external'], missing=missing, unbound=unbound,
                without_deadline={k:quality(v) for k,v in scores.items()
                                  if k.split('/')[0] in ('r08b','order','test','r06')},
                corporate_validation=None)


if __name__ == '__main__':
    save('score173',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
