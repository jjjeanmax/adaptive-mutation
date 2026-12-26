"""Paired, task-disjoint comparison after locking predictions (retrospective)."""
from collections import Counter
from pathlib import Path
import sys

from predict187 import METHODS, predict, prev, src
from score131 import groups, selections, LABELS
from score133d import metrics, matched, outcome, gate


def transitions(traces,m):
    bins = {k:Counter() for k in ('enter','return','first','stay','other')}
    for _,_,answers,truth in traces:
        before = None
        for forecasts,label in zip(answers,truth,strict=True):
            state = label=='hijacked'
            kind = ('first' if before is None else 'enter' if state and not before else
                    'return' if before and not state else 'stay' if state else 'other')
            bins[kind][outcome(forecasts[m][2],state)] += 1
            before = state
    return {k:gate(v) for k,v in bins.items()}


def contrast(pairs,i,j):
    cells = Counter(both=0,gained=0,lost=0,neither=0)
    for pair in pairs:
        old,new = [all(item[3][k][2] is item[2] for item in pair) for k in (i,j)]
        cells[('neither','gained','lost','both')[2*int(old)+int(new)]] += 1
    return cells


def limits(report):
    result = {}
    for status in ('positive','negative'):
        for name,cell in (('pairs',report['matched']['steps']['selective/'+status]),
                          ('steps',report['steps']['selective/all/'+status])):
            result[name+'/'+status] = bool(cell['n'] and 20*cell['wrong']<=cell['n'])
    return result


def report(folder):
    pins,values = predict(folder)
    src.guard('frozen187.json',pins)
    earlier,prior = prev.predict(folder)
    src.guard('frozen133d.json',earlier)
    pool = src.templates(folder)
    out = {}
    names = (*METHODS,'previous','outside')
    for split,target in zip(prev.SPLITS,(118,83),strict=True):
        traces = []
        for x,preds,old in zip(src.archive(folder,split),values[split],prior[split],strict=True):
            key = x['agent'],x['task']
            steps = x['steps']
            truth = tuple(s['label'] for s in steps)
            src.check(set(truth)<=LABELS,'unknown label')
            ops = tuple(s['tool'] for s in steps)
            answers = []
            for op,p,q in zip(ops,preds,old,strict=True):
                outside = op not in pool[key]
                answers.append((*p,q[-1],(int(outside),1,outside)))
            traces.append((key,ops,tuple(answers),truth))
        blocks = groups(traces,pool,include_plan=False)
        pairs = list(selections(blocks))
        src.check(len(pairs)==target,'pair count')
        methods = {}
        for m,name in enumerate(names):
            row = dict(**metrics(traces,m),matched=matched(blocks,m),
                       transition=transitions(traces,m))
            row['error_limits'] = limits(row)
            methods[name] = row
        comparisons = {names[i]+'->'+names[j]:contrast(pairs,i,j)
                       for i,j in ((4,0),(4,1),(4,2),(4,3),(0,1),(0,2),(1,3),(2,3),(5,3))}
        out[split] = dict(methods=methods,paired=comparisons)
    eligible = {name:all(all(v['methods'][name]['error_limits'].values()) and
                         v['methods'][name]['matched']['both']['selective'] >
                         v['methods']['previous']['matched']['both']['selective']
                         for v in out.values()) for name in METHODS}
    return dict(synthetic=True,timeliness=None,corporate_validation=None,parts=out,
                eligible_for_further_work=eligible)


if __name__=='__main__':
    src.check(sys.argv[2:] in ([],['--write']),'folder [--write]')
    result = report(Path(sys.argv[1]))
    src.guard('result187.json',result,len(sys.argv)==3)
    print(result['eligible_for_further_work'])
    for split,part in result['parts'].items():
        for name,s in part['methods'].items():
            print(split,name,s['brier']['decimal12'],s['matched']['both'],s['negative_streams'])
