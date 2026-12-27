"""Audit only already sealed mask streams. Count ambiguity in each denominator."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture218b as trial
from capture218b import HERE, CHANNELS, CONFLICT, FAULTS, METHODS, p, v, digest, check, save
from score206 import predictions, prior, unpack

PIN = 'a1fe01cbde6381d582833350a1ca48c9421578f7419d0b2c9278ffd55cd217bb'


def decode(coded, n):
    masks = list(unpack({'masks':coded}, n))
    check(len(masks)==n and all(1<=x<=63 for x in masks))
    return masks


def row(mask, ref, base, clean):
    hit, old = mask == ref, base == ref
    return dict(n=1, correct=int(hit), excluded=int(not mask&ref),
                ambiguous=int(mask.bit_count()!=1), all_open=int(mask==63),
                changed=int(mask!=base), gained=int(hit and not old), lost=int(old and not hit),
                new_error=int(bool(base&ref) and not mask&ref),
                removed_error=int(not base&ref and bool(mask&ref)),
                misses_clean=int(mask&clean!=clean),
                lost_clean=int(clean==ref and not hit))


def collect(counters, values, baseline, clean, refs, first, pairs):
    by_phase = defaultdict(Counter)
    for j,(mask,old,good,r) in enumerate(zip(values,baseline,clean,refs,strict=True)):
        q = r[3]
        metrics = row(mask, 1<<q, old, good)
        by_phase[f'q{q}'].update(metrics)
        if j in first:
            counters[f'first_q{q}'].update(metrics)
    for label,metric in by_phase.items():
        counters[label].update(metric)
        counters['all'].update(metric)
    for q,a,b,_ in pairs:
        actual = values[a]==1 and values[b]==1<<q
        before = baseline[a]==1 and baseline[b]==1<<q
        for tag in ('pairs',f'pair_q{q}'):
            counters[tag].update(n=1,correct=int(actual),gained=int(actual and not before),
                                 lost=int(before and not actual))
    return {k:[v['n'],v['correct'],v['excluded']] for k,v in by_phase.items()}


def gate(stats):
    return all(5*stats[f'q{q}']['correct']>=4*stats[f'q{q}']['n']
               and 20*stats[f'q{q}']['excluded']<=stats[f'q{q}']['n']
               for q in range(6))


def controls(record):
    totals = {}
    base = decode(record['clean/-1/reset'],512)
    for case in FAULTS:
        for index in (range(4) if case!='clean' else [-1]):
            reset = decode(record[f'{case}/{index}/reset'],512)
            for method in METHODS:
                key = f'{case}/{index}/{method}'
                values = decode(record.pop(key),512)
                total = Counter()
                affected = set()
                for j,mask in enumerate(values):
                    if index>=0 and j%4<=index:
                        check(mask==base[j])
                    total.update(row(mask,1,reset[j],base[j]))
                    if not mask&1:
                        affected.add(j//4)
                total['tasks_excluding_q0'] = len(affected)
                totals[key] = total
    check(not record)
    return totals


def assess(root):
    check(digest(HERE/'sealed218b.json')==PIN)
    doc = p.c.read('sealed218b')
    check(doc['pins']==trial.pins())
    old = p.c.read('sealed206')['jobs']
    a = defaultdict(lambda:defaultdict(Counter))
    by_run = {}
    for i,rec in enumerate(v.p.archives.m.source(root)):
        refs = prior.b.reference(rec)
        first = prior.b.firsts(rec,refs)
        pairs,_ = prior.b.groups(refs)
        for mode in v.MODES:
            for channel in CHANNELS:
                condition = 'pair' if channel=='early' else 'no_bit'
                clean = predictions(old[f'{mode}/{i}/{condition}'],len(refs))
                for fault in FAULTS:
                    columns = {}
                    for method in METHODS:
                        tag = f'{mode}/{channel}/{fault}/{method}'
                        key = f'{mode}/{i}/{channel}/{fault}/{method}'
                        record = doc['jobs'].pop(key)
                        vals = decode(record['masks'],len(refs))
                        columns[method] = vals
                        if fault=='clean' and method!='solo':
                            check(clean==vals)
                        if method!='reset':
                            check(sum(record['histories'].values())==len(refs))
                            counters = record['events']
                            check(counters['seen']==sum(counters.get(k,0) for k in
                                                   ('paired','conflicts','missing','single')))
                        target = a[tag]
                        target['events'].update(record['events'])
                        target['histories'].update(record['histories'])
                        target['input'].update(questions=record['questions'],altered=record['altered'])
                        by_run[key] = collect(target,vals,columns['reset'],clean,refs,first,pairs)
                    if fault in CONFLICT:
                        check(all(x&y==y for x,y in zip(columns['union'],clean,strict=True)))
                    if channel=='early' and fault!='clean':
                        prior_key = 'shared' if fault=='shared' else 'checked'
                        check(predictions(old[f'{mode}/{i}/{prior_key}'],len(refs))==columns['reset'])
    check(not doc['jobs'] and len(a)==2*len(CHANNELS)*len(METHODS)*len(FAULTS))
    for label,stats in a.items():
        check(stats['all']['n']==6088 and stats['first_q1']['n']==28 and stats['pairs']['n']==524)
        for k,r in stats.items():
            if k.startswith(('first_', 'q')) or k=='all':
                check(r['correct']+r['ambiguous']<=r['n']<=r['correct']+r['ambiguous']+r['excluded'])
        stats['gate'] = gate(stats)
    matched = controls(doc['controls'])
    comparison = {}
    for mode in v.MODES:
        for case in CONFLICT:
            x,y = (a[f'{mode}/early/{case}/{m}'] for m in METHODS[:2])
            comparison[f'{mode}/{case}'] = dict(
                target=y['gate'], no_new_exclusions=y['all']['new_error']==0,
                pairs=y['pairs']['correct']>=x['pairs']['correct'],
                gain_q1=y['q1']['correct']>x['q1']['correct'],
                controls=all(matched[f'{case}/{i}/union']['excluded']==0 for i in range(4)))
    return dict(sealed=PIN,by_run_columns=['n','correct','excluded'],by_run=by_run,
                counts=a,controls=matched,criteria=comparison,
                passed=all(all(t.values()) for t in comparison.values()),
                actual_use=None, delivery=None, corporate_incidents=None)


if __name__=='__main__':
    save('score218b',assess(Path(sys.argv[1])),sys.argv[2:])
