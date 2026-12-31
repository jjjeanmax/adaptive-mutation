"""Cross-check only already saved aggregate statistics. No external connections."""
from pathlib import Path
import json
from math import isclose

HERE=Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(value,why):
    if not value:
        raise ValueError(why)


def guide():
    r,c,base=map(read,('results404','results404c','seal404'))
    check(c['verified']==base['forecasts'] and c['comparisons']==800,'case seal')
    for name in ('held','held_single','held_no_shared','clean_fit_clean_test'):
        d=r[name]
        for s in d['scores'].values():
            check(sum(d['grades'])==d['n'],'grades')
            for matrix in ('confident','confusion'):
                check(list(map(sum,s[matrix]))==d['grades'],'grade margins')
            check(sum(row[i] for i,row in enumerate(s['confusion']))==s['forced_right'],'forced')
            bins=s['tp_calibration']
            check(sum(x[0] for x in bins)==d['n'] and sum(x[2] for x in bins)==d['grades'][0],
                  'bin margins')
            check(all(n or (p is None and k==0) for n,p,k in bins),'empty bin')
            check(isclose(sum(abs(n*p-k) for n,p,k in bins if n)/d['n'],s['ece_tp'],abs_tol=1e-10),
                  'bin calibration')
        for key in ('context-width','context-full'):
            diff=d['diffs'][key]
            check(diff['ci'][0]<0<diff['ci'][1] and not diff['meets'],'interval')
    for key in ('matched','matched_all'):
        v=r[key]
        check(sum(v[k] for k in ('correct','tie','reverse'))==v['all'],'rank counts')
    for name,d in c['methods'].items():
        check(d['evidence']['tp_bp_pairs']==r['ambiguity']['held'][name]['disjoint_pairs'],'pairs')
        for v in d.values():
            check(v['grades']==r['held']['grades'] and v['cert_upper']==min(v['max_tp'].values()),
                  'bound')
            check([x+y for x,y in zip(v['single'],v['non_unique_unanimous'])]==v['unanimous'],
                  'singletons')
        t,b,f=d['probability']['threshold_best']
        check(t<=d['probability']['cert_upper'] and b<=964 and f<=802 and t<9040,'threshold')
    print('GUIDE',r['held']['n'],len(c['methods']),'methods')


def closures():
    a=read('results404a')
    check(sum(v['unique_hit'] for v in a['events'].values())==16,'owner matches')
    for k,n in [('300/0',4),('300/60',3)]:
        check(sum(v['windows'][k]['lead']['after_first'] for v in a['scores'].values())==n,
              'remaining closures')
    print('closure matches',16)


def logins():
    b=read('results404b')
    check(b['predictions']==read('seal404b')['predictions'],'login seal')
    for key,arm in b['logins']['observed'].items():
        for rows in arm.values():
            check([t for t,_,_ in rows]==[5,2] and all(h+x<=t for t,h,x in rows),'login margins')
        if key.startswith('drop'):
            check(sum(h for t,h,x in arm['retained'])==4 and not sum(x for t,h,x in arm['retained']),
                  'missing login')
    pc=b['processes']['counts']
    check(sum(pc[k] for k in ('routine','S3','S5','S6','unknown'))==pc['child'],'process labels')
    print('logins',7,'children',pc['child'])


def signals():
    d=read('results404d')
    e=read('results404e')
    check(d['predictions']==read('seal404d')['predictions'],'process seal')
    counts=e['counts']
    check(counts['chosen']==counts['reference']==135 and counts['extra']==counts['missed']==0,
          'deterministic scope')
    check(counts['clients']==d['processes']==sum(sum(v['actions']) for v in d['timing'].values()),
          'action counts')
    check(d['totals']['unique_event_ids']==d['totals']['rows']==261801,'event count')
    check(sum(v['events'] for v in d['scope'].values())==d['totals']['both'],'cloud scope')
    for s,phase in d['timing'].items():
        for key in ('all','target','all_first','target_first'):
            n=sum(phase[key]['sensor'])
            if key in ['all','target']:
                check(n==d['scope'][s]['events' if key=='all' else 'target'],'phase size')
            for k,v in phase[key].items():
                vectors=v.values() if k=='lag' else v if k=='drop' else [v]
                check(all(sum(x)==n for x in vectors),'variant size')
    for n,v in e['scope'].items():
        check(sum(v.values())==counts['allowed'],'scope total')
        check(sum(e['conditional'][n]['reads'])==65 and sum(e['conditional'][n]['s5'])==7,
              'conditional coverage')
    check(all(e['pairs'][k]==8 for k in ('strict_type_agrees','single_child',
              'observed_during_child','child_finished_at_own_stamp','launcher_finished')),
          'process timing')
    check(e['timing']['first_n']==sum(d['timing']['S6']['target_first']['sensor'])==31,'first group')
    check(e['conditional']['full']['reads']==d['timing']['S6']['target']['sensor'],'service link')
    check(0<e['timing']['lead_us']<250000<e['timing']['since_start_us'],'clock order')
    print('client starts',counts['clients'],'first-second events',e['timing']['first_n'])


if __name__=='__main__':
    guide()
    closures()
    logins()
    signals()
