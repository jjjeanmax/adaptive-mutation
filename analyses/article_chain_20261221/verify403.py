"""Check consistency of the public, sealed 403 summaries. No input traces required."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent
PHASES = tuple('q' + str(i) for i in range(6))
MODES = ('resume','part','new')
SOURCES = ('r04','r05','r06')


def check(ok, *msg):
    if not ok:
        raise ValueError(msg)


def load(suffix):
    result = json.loads((HERE / f'results403{suffix}.json').read_bytes())
    seal = json.loads((HERE / f'seal403{suffix}.json').read_bytes())
    check(result['summary'] == seal['summary'], suffix, 'summary')
    check(seal['observations'] == result['summary']['forecasts'], suffix, 'hash')
    check(seal['blocks'] == 276 and len(seal['program']) == 40, suffix, 'program')
    return result


def total(table, name, keys):
    rows = [table[k] for k in keys]
    for metric, value in table[name].items():
        check(sum(v[metric] for v in rows) == value, name, metric)


def verify():
    a, b, d = (load(s) for s in ('','b','c'))
    for table in (a['pairs'],a['calls']):
        for keys in (SOURCES, MODES, ('q1','q2','q4')):
            total(table,'diff',['diff_'+k for k in keys])
    for key, row in a['pairs'].items():
        check(2*row['n']==a['calls'][key]['n'],key)
    # First series counts an AND for every metric. Convert exclusions to OR.
    for key, n, wrong, miss in [('all',9483,33,39),('diff',9047,29,35)]:
        rc,rp = a['calls'][key],a['pairs'][key]
        check(rp['n']==n and rc['excluded']-rp['excluded']==wrong,key)
        check(rc['loss_ex']-rp['loss_ex']==miss and rp['strict']==0,key)
    check(a['summary']['pairs']==a['pairs']['all']['n'],'size')
    total(b['support'],'all',PHASES)
    total(b['support'],'all',SOURCES)
    for arm in ('full/','loss/'):
        for table in (b['pairs'], b['calls']):
            for group in (SOURCES,MODES):
                total(table,arm+'all',[arm+k for k in group])
        for group in (SOURCES,MODES,PHASES[1:]):
            total(b['pairs'],arm+'diff',[arm+'diff_'+k for k in group])
        total(b['calls'],arm+'all',[arm+k for k in PHASES])
        total(b['calls'],arm+'switch',[arm+'to_'+k for k in PHASES])
        total(b['calls'],arm+'all',[arm+'routine',arm+'other'])
        check(arm+'diff_same_history' not in b['pairs'],'prefix overlap')
        check(b['pairs'][arm+'same_history']['n']==207,'prefix size')
        for k,r in b['pairs'].items():
            if k.startswith(arm):
                check(0==r['strict']<=r['worker']<=r['dispatch']<=r['correct']<=r['n'],k)
                check(r['correct']+r['excluded']<=r['n'],k)
        check(2*b['summary']['pairs']==b['calls'][arm+'all']['n']==82590,'size')
    x = d['results']
    for arm in x['all']:
        table = {k:v[arm] for k,v in x.items()}
        for name, keys in [('all',SOURCES), ('all',PHASES), ('all',('routine','other')),
                           ('switch',['to_'+k for k in PHASES]),
                           ('switch',[k+'_switch' for k in SOURCES]),
                           ('diff',['pair_'+k for k in PHASES[1:]])]:
            total(table,name,keys)
        for tag,r in table.items():
            base = x[tag]['prev']
            check(0<=r['correct']<=r['n']-r['excluded'],arm,tag)
            check(r['n']==base['n'],arm,tag)
            if 'gain' in r:
                check(r['correct']==base['correct']+r['gain']-r['lost'],arm,tag)
                check(r['excluded']==base['excluded']+r['new_ex'],arm,tag)
                if arm=='closure':
                    check(r['lost']==r['new_ex']==0,arm,tag)
        for key in ('all',*PHASES,*SOURCES,'routine','other'):
            check(table[key]['n']==b['support'][key]['n'],key)
    for t, u in [('paired_calls', b['calls']['loss/all']),
                 ('pairs',b['pairs']['loss/all']),('diff', b['pairs']['loss/diff'])]:
        for arm, k, e in [('prev','prev','prev_ex'),('original','correct','excluded')]:
            row = x[t][arm]
            check((row['n'],row['correct'],row['excluded'])==(u['n'],u[k],u[e]),t,arm)
    check(x['all']['closure']['gain']==x['routine']['closure']['gain']==119,'gain')
    check(x['switch']['closure']['gain']==0,'switch')
    check(x['all']['original']['new_ex']==x['q1']['original']['new_ex']==11,'risk')
    check(x['all']['closure']['n']==d['summary']['checks']['observations']==202466,'n')
    print('403 series checked. +119 routine, +0 switches, 0 added exclusions.')


if __name__ == '__main__':
    verify()
