"""Recheck both published summaries. No raw data used."""
from collections import Counter, defaultdict
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def require(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def main():
    report=read('results369')
    require(report['seal']==read('seal369'))
    counts=report['totals']
    for group in ('r04','r05'):
        for plan in ('full','4/32','no_status'):
            k=group+'/'+plan+'/'
            for arm in ('all','replicated'):
                name=k+arm+'/'
                for field in ('correct','excluded','n','missing','lost','rescued','changed'):
                    total=counts[name+'all'][field]
                    for labels in (('start','ongoing','transition'),('routine','preparation','incident'),
                                   tuple('q'+str(q) for q in range(6))):
                        require(total==sum(counts.get(name+tag,{}).get(field,0) for tag in labels))
                fixed=counts[name+'all']
                old=counts[k+'base/all']
                require(old['correct']==fixed['correct']+fixed['lost'])
                require(old['excluded']==fixed['excluded']+fixed['rescued'])
                if arm=='replicated':
                    require(fixed['lost']==0 and fixed['rescued']>0)
    intervals=read('transitions369')
    require(sum(v['n'] for v in intervals['intervals'].values())==285)
    require(sum(intervals['changes'].values())==276)
    live=read('results369b')
    require(live['seal']==read('seal369b'))
    require(live['seal']['calibration']==report['seal']['tables'])
    groups=defaultdict(Counter)
    passes=Counter()
    total=Counter()
    require(len(live['blocks'])==12)
    for record in live['blocks']:
        prefix=record['mode']+'/'
        counts=record['counts']
        audit=record['audit']
        groups[prefix+'audit'].update(audit)
        total.update(audit)
        require(audit['common']+audit['unmatched']==audit['calls'])
        require(audit['control_only']+audit['common']==audit['control'])
        for key,v in counts.items():
            groups[prefix+key].update(v)
            require(v['strict']<=v['own']<=v['exact']<=v['n']-v['excluded']-v['missing'])
            require(v['strict']<=v['possible_strict']<=v['possible']<=v['entry']<=v['trigger'])
        for arm in ('base','replicated','fresh','no_status'):
            for tag in ('op','first'):
                key=arm+'/'+tag+'/'
                per_phase=[v for k,v in counts.items() if k.startswith(key+'q')]
                if not per_phase:
                    require(tag=='first' and not record['level'])
                    continue
                require(counts[key+'all']['n']==audit['calls' if tag=='op' else 'transitions'])
                for field,n in counts[key+'all'].items():
                    require(n==sum(v[field] for v in per_phase))
                for field in ('strict','own'):
                    passes[key+field]+=int(all(5*v[field]>=4*v['n'] and
                        20*v['excluded']<=v['n'] for v in per_phase))
    total['blocks']=12
    require(total==live['totals'] and dict(groups)==live['groups'])
    print(dict(passes))
    print('Archive counts, sealed config, local totals and both timing gates OK')


if __name__=='__main__':
    main()
