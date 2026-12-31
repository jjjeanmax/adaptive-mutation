"""Aggregate arithmetic. No primary records or network are needed."""
import json
from hashlib import sha256
from pathlib import Path

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent provenance or aggregate')


def load(tag):
    data,pin=read('results'+tag),read('seal'+tag)
    check(data['seal']==pin['forecasts'] and pin['inputs']==read('seal369')['inputs'])
    for name,value in pin['files'].items():
        path=(LAB if name.startswith('phase_') else HERE)/name
        check(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==value)
    return data


def main():
    a,b=load('382'),load('382b')
    archives=read('results369')['archives']
    for src,counts in a['counts'].items():
        check(counts['eligible']==archives[src+'/positions']==2*counts['pairs']+counts['remainder'])
        check(counts['dropped']==archives[src+'/unbound'])
        check(counts['records']==archives[src+'/blocks'])
    check(sum(v['pairs'] for v in a['counts'].values())==read('seal382')['pairs'])
    for tag,group in a['paired'].items():
        n=group['known']['pairs']
        for arm,v in group.items():
            check(v['n']==n*2 and v['pairs']==n)
            check(v['both_joint']<=v['both_correct']<=v['correct']//2<=n)
            check(2*v['both_joint']<=v['joint']<=min(v['correct'],v['assigned']))
            check(v['assigned']+v['wrong_lane']<=v['n']>=v['correct']+v['excluded'])
            if arm not in ('last_bad','wrong_source'):
                check(v['wrong_lane']==0 and v['excluded']<=group['known']['excluded'])
        for arm in ('selected_bad','selected_loss_bad'):
            diff=a['difference'][tag+'/'+arm]
            check(diff['gain']-diff['loss']==group[arm]['both_joint']
                  -group[arm.replace('selected','tail')]['both_joint'])
    for tag in ('all','contrast','strict','transition'):
        key='order' if tag=='all' else 'order_'+tag
        check(a['paired'][tag]['known']['both_joint']==b['pairs'][key]['known'])
        check(a['paired'][tag]['known']['pairs']==b['pairs'][key]['n'])
        for phase,entries in a['phases'].items():
            if phase.startswith(tag+'/'):
                ref=b['phase'][key+'/'+phase.split('/')[1]]
                check(entries['known']['joint']==ref['known'])
                check(entries['known']['excluded']==ref['excluded_bound'])
                check(entries['known']['n']==ref['n'])
    for tag,group in b['pairs'].items():
        check(0==group['latest3']<=group['latest4']<=group['spaced']<=group['all']
              <=group['known']<=group['n'])
        check(0==group['latest3_bound']<=group['latest4_bound']<=group['spaced_bound']
              <=group['all_bound']<=group['n'])
        rows=[r for k,r in b['phase'].items() if k.startswith(tag+'/')]
        check(sum(r['n'] for r in rows)==group['n']*(1 if tag.endswith('_transition') else 2))
        for r in rows:
            check(r['latest4']<=r['spaced']<=r['all']<=r['known']<=r['n']-r['excluded_bound'])
            check(r['spaced']<=r['spaced_phase']<=r['known'])
    check(sum(x.get('matched',0) for x in b['paths'].values())==b['pairs']['path']['n'])
    for k,row in b['paths'].items():
        check(row.get('matched',0)<=row.get('any_match',0)<=row['eligible'])
        if k!='0':
            check(row.get('matched',0)==b['phase'].get('path_contrast/q'+k,{}).get('n',0))
    detail=read('pairs382')
    check(detail['seal']==b['seal'])
    for mode,group in [('order','order_strict'),('path','path_contrast')]:
        total=b['pairs'][group]
        rows=[r for k,r in detail['groups'].items() if k.startswith(mode+'/')]
        for field,target in [('joint','spaced'),('n','n'),('known','known')]:
            check(sum(r[field] for r in rows)==total[target])
        for r in rows:
            check(0<=r['first_joint']<=r['first']<=r['n'] and
                  r['first_joint']<=r['joint']<=r['known']<=r['n'])
    print('Verified both seals,',len(a['paired']),'original groups,',
          len(b['pairs']),'rotation groups and',len(b['phase']),'phase groups.')


if __name__=='__main__':
    main()
