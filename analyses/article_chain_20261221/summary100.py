"""Aggregate immutable per-condition evidence without losing signed paired effects."""
from collections import Counter
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score100 as audit
from score100 import MODES, read, require, HERE, sha
from sensitivity100 import OPTIONS
from fresh100 import RULES as FRESH


def total(rows):
    out = Counter()
    for c in rows:
        out.update(c)
    return out


def combine(rows,names):
    def pool(name):
        windows = [total(d['totals'][str(i)][name] for d in rows) for i in range(4)]
        stable = [sum(d['stable'][name][q] for d in rows) for q in range(6)]
        changes = {k:total(d['changes'][name][k] for d in rows) for k in audit.GROUPS}
        matched = {}
        for pair in rows[0]['matched']:
            n = sum(r['matched'][pair]['pairs'] for r in rows)
            c = total(r['matched'][pair]['outcomes'][name] for r in rows)
            require(n>=c['both']>=0 and c['delta_min']<=c['delta']<=c['delta_max']
                    and c['delta']==c['gained']-c['lost'],'paired contrasts')
            matched[pair] = dict(c,n=n)
        return dict(windows=windows,stable=stable,changes=changes,matched=matched,
                    held=total(d['r05'][name] for d in rows))
    return {name:pool(name) for name in names}


def timing(rows):
    pooled = {k:total(r[k] for r in rows) for k in ('raw','validated','removed')}
    pooled['maximum_ns'] = max(r['timing_ns'][-1] for r in rows)
    pooled['transitions'] = {k:total(r['transitions'][k] for r in rows) for k in audit.GROUPS}
    pooled['phase'] = [total(t[q] for r in rows for t in r['tables'].values()) for q in range(6)]
    for k in ('hit','wrong','n','use_n','use_wrong','use_hit'):
        require(sum(c[k] for c in pooled['phase'])==pooled['raw'][k],'phase total')
    require(pooled['raw']['n']==155520 and pooled['transitions']['all']['n']==15564,'population')
    return pooled


def summarize():
    groups = {kind:[read(m+'100_'+kind) for m in MODES]
              for kind in ('paired','online','fresh','sensitivity')}
    p = combine(groups['paired'],audit.RULES)
    f = combine(groups['fresh'],FRESH)
    for m in ('agree','control'):
        require(p[m]==f[m],'paired reference')
    measured = timing(groups['online'])
    second = groups['sensitivity']
    actual = timing([d['online'] for d in second])
    data = {k:total(d['counts'][k] for d in second) for k in OPTIONS}
    stable = {k:[sum(d['stable'][k][q] for d in second) for q in range(6)] for k in ('grids','all')}
    for mode,r,s in zip(MODES,groups['online'],second,strict=True):
        require(r['clock_sha256']==sha(HERE/(mode+'100_trace.json')) and
                s['trace']==sha(HERE/(mode+'100_agree.json')),'clock inputs')
    evidence = read('evidence100_result')
    events = total(c for m in MODES for c in evidence[m]['by_phase'])
    require(events['wrong']==measured['raw']['use_wrong'],'errors')
    why = read('why100_result')
    for m in ('control','entry34','follow'):
        require(why['total'][m+'_hit']==p[m]['changes']['q34']['hit'],'transition check')
    return dict(paired=p,fresh=f,repeat=total(r['detail'] for r in groups['fresh']),
                entry34=measured,agree=actual,delivery=data,stable=stable,events=events,
                held_agree=total(r['held'] for r in second))


if __name__=='__main__':
    report = summarize()
    audit.stats.write('summary100_result',report,sys.argv[1:])
    for name,r in report['delivery'].items():
        print(name,r['pass_both'],r['hit'],r['use_hit'],r['use_wrong'])
