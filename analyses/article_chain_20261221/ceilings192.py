"""Descriptive bounds for the observed support of a fixed refinement.

Only vary the yes/no decision on a single existing proposal. This script
does not learn a deployable rule or return the identities of selected cells.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys

import reference_order146 as order
import score192 as calc
import score192b as second
from phase_request_persistence import keys
from phase_request_prior_shape import descriptions
from score192 import digest, HERE, read, save, model, m, reference, check, confirm


def bound(records):
    # A bin is unusable if even one new exclusion would result.
    # Otherwise we can keep all its gains. The sum is an attainable
    # in-sample upper bound on gains with zero added exclusions.
    counts = defaultdict(Counter)
    for signature,gain,extra in records:
        counts[signature].update(n=1,gain=gain,extra=extra)
    report = Counter(groups=len(counts))
    for c in counts.values():
        report.update(c)
        if c['extra']:
            if c['gain']:
                report.update(mixed=1,inseparable=c['gain'],mixed_extra=c['extra'])
        else:
            report['ceiling'] += c['gain']
    check(report['ceiling']+report['inseparable']==report['gain'])
    return report


def evaluate(root):
    check(digest(HERE/'sealed192.json')==calc.SEAL and
          digest(HERE/'held192.json')==second.SEAL)
    recorded = read('sealed192')
    check(recorded['pins']==model.pins())
    stable = read('held192')
    check(stable['pins']==second.held.pins())
    old = model.parent(root)
    table,cut = model.load_model()
    fit = second.held.trained()
    order.provenance(root)
    cells = defaultdict(list)
    totals = defaultdict(Counter)
    for i,rec in enumerate(m.source(root)):
        raw = m.incoming(rec)
        refs = reference(rec)
        tags = order.ordering(rec)
        for mode in m.MODES:
            key = f'r08b/{mode}/{i}'
            cols = confirm(old[key],recorded['records'][key],raw,'r08b',i,mode,table,cut)
            loss = tuple(m.losses(len(raw),mode,i))
            forecasts = second.held.replay(raw,[0,len(raw)],loss,cols[0],fit)
            check(second.sha256(second.pack(forecasts)).hexdigest()==stable['records'][key][2])
            for row,ctx,ref,tag in zip(forecasts,model.contexts(raw,loss),refs,tags,strict=True):
                if row.base==row.code:
                    continue
                chosen = next(k for k in keys(ctx) if k in table)
                code = keys(ctx)[0]
                detailed = tuple(descriptions(ctx))[3][0]
                for arm in ('code','persistent95'):
                    if getattr(row,arm)==row.base:
                        continue
                    check(getattr(row,arm)==row.code)
                    q = ref[3]
                    label = 1 << q
                    gain = int(label==row.code)
                    extra = int(not gain and bool(label & row.base))
                    k = f'{mode}/{arm}'
                    totals[k].update(proposals=1,gain=gain,extra=extra,edge=int(ref[5]),
                                     extra_before=int(extra and tag=='before'),
                                     gain_before=int(gain and tag=='before'))
                    for view,info in [('used',chosen),('codes',code),('forms',detailed)]:
                        signature = row.base,row.code,info
                        cells[k+'/'+view].append((signature,gain,extra))
    prior = read('result192b')['by_phase']
    for group,v in totals.items():
        cell = prior['r08b/'+group]['all']
        check(v['gain']==cell['gain'] and v['extra']==cell['introduced'])
    return dict(seal=second.SEAL, proposals=totals,
                hindsight={k:bound(v) for k,v in cells.items()})


if __name__=='__main__':
    save('ceilings192',evaluate(Path(sys.argv[1])),sys.argv[2:])
