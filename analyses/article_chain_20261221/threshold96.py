"""Paired sensitivity to two common thresholds, using only existing r06 replies.

A rounded peak exactly at a counterfactual threshold is ambiguous. In that case
report both uniform tie conventions. They are sensitivity scenarios, not bounds
on the number of cells passing both criteria.
"""
from bisect import bisect_left, bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import audit96 as audit
from score96 import START, STEP, HORIZON, PROFILES, MODES, read, require, schedule, verdict

NATIVE = {'recurrence':830000, 'duration':780000}
FIELDS = ('n','hit','wrong','unknown','late','singleton','q0','false_q0','no_vector','rounded_equal')
COUNTS = FIELDS + tuple('use_'+k for k in FIELDS)


def tables():
    return {p:[Counter(dict.fromkeys(COUNTS,0)) for _ in range(6)] for p in PROFILES}


def decision(p, saved, native, threshold, accept):
    """The original reply resolves a native tie even if the stored peak is rounded."""
    peak = max(p)
    label = p.index(peak)
    if peak == native:
        require(saved in (label,6), 'inconsistent native tie')
    else:
        require(saved == (label if peak > native else 6), 'inconsistent native response')
    if threshold == native:
        return saved
    return label if peak > threshold or (peak == threshold and accept) else 6


def add(c, prefix, q, code, mark, peak, threshold):
    c[prefix+'n'] += 1
    c[prefix+mark] += 1
    c[prefix+'singleton'] += int(code != 6)
    c[prefix+'q0'] += int(code == 0)
    c[prefix+'false_q0'] += int(code == 0 and q != 0)
    c[prefix+'no_vector'] += int(peak < 0)
    c[prefix+'rounded_equal'] += int(peak == threshold)


def options(model):
    for threshold in NATIVE.values():
        yield threshold,False
        if threshold != NATIVE[model]:
            yield threshold,True


def plans():
    return {(model,t,a):tables() for model in NATIVE for t,a in options(model)}


def count(log, ts, qs, profile, cells, checks):
    arrivals = schedule(log)
    for i, (row, at) in enumerate(zip(log,arrivals,strict=True)):
        t = START+i*STEP
        j = bisect_left(ts,t)-1
        q = qs[j]
        stop = min(HORIZON,ts[j+1]) if j+1 < len(ts) else HORIZON
        at_q = qs[bisect_right(ts,at)-1] if at < HORIZON else None
        for col, (model, native) in enumerate(NATIVE.items()):
            vector = row[5+6*col:11+6*col]
            saved = row[1+col]
            peak = max(vector)
            decision(vector,saved,native,native,False)
            checks[model]['checked'] += 1
            checks[model]['native_rounded_equal'] += int(peak == native)
            checks[model]['other_rounded_equal'] += int(peak in NATIVE.values() and peak != native)
            if i % 4:
                continue
            for threshold,accept in options(model):
                code = decision(vector,saved,native,threshold,accept)
                group = cells[model,threshold,accept][profile]
                mark = verdict(q,at,t,stop,code)
                add(group[q],'',q,code,mark,peak,threshold)
                if at_q is not None:
                    mark = verdict(at_q,at,t,HORIZON,code)
                    add(group[at_q],'use_',at_q,code,mark,peak,threshold)


def summarize(groups):
    total = Counter(dict.fromkeys(COUNTS+audit.GATES,0))
    for p in PROFILES:
        for c in groups[p]:
            for prefix in ('','use_'):
                require(c[prefix+'n'] == c[prefix+'singleton'] + c[prefix+'unknown']
                        and c[prefix+'singleton'] == sum(c[prefix+k] for k in ('hit','wrong','late')),
                        'accounting')
            cut, use = audit.gate(c,''), audit.gate(c,'use_')
            total.update(c)
            total.update(pass_cut=int(cut),pass_use=int(use),pass_both=int(cut and use))
    slow = groups['slower_agent'][5]
    cut, use = audit.gate(slow,''), audit.gate(slow,'use_')
    return dict(total=total, q5_slower=dict(slow,pass_cut=cut,pass_use=use,pass_both=cut and use))


def score(mode, records, pin):
    from measure96 import sha
    trace, original = read(mode+'96_trace'), read(mode+'96_result')
    require(trace['mode']==original['mode']==mode and trace['selection']==original['selection']==pin
            and trace['methods']==audit.METHODS and len(trace['runs'])==252
            and sha(HERE/(mode+'96_trace.json'))==original['trace'], 'input')
    logs = dict(trace['runs'][36:])
    require(set(logs)==set(records) and len(records)==216, 'population')
    checks = {m:Counter() for m in NATIVE}
    cells = plans()
    for uid,(p,ts,qs) in records.items():
        count(logs[uid],ts,qs,p,cells,checks)
    result = {}
    for (model,threshold,accept),groups in cells.items():
        native = threshold == NATIVE[model]
        if native:
            method = 'instant' if model=='recurrence' else 'duration'
            for p in PROFILES:
                for q,c in enumerate(groups[p]):
                    ref = original['profiles'][p][method][q]
                    require(all(c[k]==ref[k] for k in audit.FIELDS+('late','use_late')), 'native count')
        summary = summarize(groups)
        require(summary['total']['n']==25920, 'denominator')
        key = model+'_'+str(threshold//10000)
        if accept:
            if summary['total']['rounded_equal']==0:
                require(summary==result[key], 'unexpected rounding effect')
                continue
            key += '_accept_equal'
        result[key] = summary
    return dict(trace=original['trace'], native_checks=checks, comparisons=result)


def run(root):
    import measure96
    _, heads = measure96.load(measure96.PIN)
    require(all(heads[k].threshold == v/1000000 for k,v in NATIVE.items()), 'native threshold')
    records = audit.runs(root)
    modes = {m:score(m,records,measure96.PIN) for m in MODES}
    totals = {}
    for key in sorted(set().union(*(row['comparisons'] for row in modes.values()))):
        total = Counter()
        for row in modes.values():
            options = row['comparisons']
            total.update(options[key if key in options else key.removesuffix('_accept_equal')]['total'])
        totals[key] = total
    return dict(selection=measure96.PIN,native_ppm=NATIVE,modes=modes,totals=totals,
                ties='Native uses stored decisions. Other thresholds reject equal rounded peaks '
                     'unless suffixed _accept_equal. When ties occur, exact alternative outcomes are unknown.')


if __name__ == '__main__':
    root,*flags = sys.argv[1:]
    require(flags in ([],['--write']), 'arguments')
    report = run(Path(root))
    if flags:
        with (HERE/'threshold96.json').open('x',encoding='utf8',newline='\n') as f:
            json.dump(report,f,sort_keys=True,indent=1,allow_nan=False)
            f.write('\n')
    else:
        require(report==read('threshold96'), 'different comparison')
    for key,c in report['totals'].items():
        print(key,*(c[k] for k in ('pass_both','hit','wrong','unknown','use_hit','use_wrong','rounded_equal')))
