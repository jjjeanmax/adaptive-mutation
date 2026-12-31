"""Check published totals without raw observations. Local archives not needed."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def main():
    seal, result = read('seal408'), read('results408')
    check(seal['summary'] == result['summary'] and seal['blocks']==276)
    check(seal['observations']==seal['summary']['forecasts'])
    g = result['groups']
    c = seal['summary']['checks']
    check(c['tasks']==506 and c['peak']==21 and c['groups']==25)
    check(0<=c['pooled_lost']<=c['different']<=c['observations']==202466)
    check(g['switch']['full']['n']==3005 and g['diff']['full']['n']==40411)
    old = read('results403c')['results']
    for tag, arms in g.items():
        check(set(arms)=={'pooled','closure','loss','full'})
        check(arms['closure']=={k:old[tag]['closure'][k] for k in ('n','correct','excluded')})
        for arm, x in arms.items():
            n = x['n']
            check(n==arms['closure']['n'] and all(0<=value<=n for value in x.values()))
            check(x['correct']+x['excluded']<=n)
            if arm in ('full','loss'):
                check(x['strict']<=x['paired']<=x['own']<=x['correct'])
                check(x['both']<=x['earlier']<=x['ready'])
                for a,b in [('strict','both'),('paired','earlier'),('own','ready')]:
                    check(x[a]<=x[b] and x[b]-x[a]<=n-x['correct'])
            if 'gain' in x:
                base = arms['closure']
                check(x['correct']==base['correct']+x['gain']-x['lost'])
                check(x['added']<=x['excluded']<=x['added']+base['excluded'])
        check(arms['loss']['correct']<=arms['full']['correct'])
        check(arms['loss']['excluded']<=arms['full']['excluded'])
    for dest, tags in [('all',['r04','r05','r06']),
                       ('all',['q'+str(i) for i in range(6)]),
                       ('switch',['to_q'+str(i) for i in range(6)]),
                       ('diff',['pair_q'+str(i) for i in range(1,6)])]:
        for arm, x in g[dest].items():
            for field, value in x.items():
                check(value==sum(g[tag][arm][field] for tag in tags))
    check(g['all']['full']['n']==c['observations'])
    check(result['ns']['full']['control_read']==result['ns']['loss']['control_read'])
    for delays in result['ns'].values():
        for samples in delays.values():
            check(len(samples)==3 and sorted(samples)==samples)
    ext = read('external408')
    totals = ext['counts']
    check(totals['latest']==269 and totals['rows']==500 and totals['attempts']==99)
    groups=ext['groups']
    check(groups['push']['rows']+groups['pr']['rows']==totals['rows'])
    check(sum(ext['by_request'].values())==groups['pr']['inside'])
    for key, value in groups['pr'].items():
        check(value==groups['incident'].get(key,0)+groups['comparison'].get(key,0))
    for y in groups.values():
        check(y['rows']==sum(y.get(k,0) for k in ('skipped','unconfirmed','old_intervals','executions')))
        check(y['executions']==y.get('after',0)+y['inside']+y.get('early_or_tied',0))
        check(y['visible_review']<=y['eventual_review']<=y['inside'])
        for d in ('0','1','2','5'):
            check(y['approved_'+d]<=y['job_'+d]<=y['parent_'+d]<=y['inside'])
        for field in ('approved','job','parent'):
            v=[y[field+'_'+d] for d in ('0','1','2','5')]
            check(sorted(v,reverse=True)==v)
    print('408: valid totals for',len(g),'groups, 4 models and',totals['rows'],'external jobs')


if __name__ == '__main__':
    main()
