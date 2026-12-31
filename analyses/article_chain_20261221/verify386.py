"""Audit denominators, masks and registry joins with no new network requests."""
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def main():
    s=read('seal386')
    r=read('results386')
    check(hashlib.sha256(json.dumps(s,sort_keys=True,separators=(',',':')).encode()).hexdigest()==r['seal'])
    check(s['total']==213 and s['job_steps']==[11,11] and s['same_steps'])
    check(s['cleanups']=={'completed':7})
    check(set(r['registry'])==set(s['public']) and len(r['registry'])==4)
    for k,data in r['registry'].items():
        check(set(data)=={'cezar-cli','cezar-run','@open-mercato/cezar'})
        for row in data.values():
            check(row['bound'] and not row['same_head'] and not row['github_job_reported'])
            check(0<row['build_log_from_step']<row['publication_log_from_step'])
    for delay,profile in s['profiles'].items():
        groups=profile['groups']
        all_=groups['all']
        check((all_['n'],all_['steps'])==(s['registered'],s['attempts'])==(26,14))
        for g in groups.values():
            check(sum(g['coverage'].values())==g['n'] and g['coverage']['matched']==g['steps'])
            check(0<=g['counts']['prior_finish']<=g['counts']['clean']<=g['steps'])
            check(g['counts']['novel']+g['unknown_novel']<=g['steps'])
        for key in ('n','steps'):
            check(all_[key]==groups['background'][key]+groups['remaining'][key]+1)
        p=profile['public']
        featured=p['51973489383']
        check(not p['51900644971']['clean'] and featured['clean'])
        check(featured['prior_finish']==(218>1+int(delay)))
        for key in all_['counts']:
            check(all_['counts'][key]==groups['background']['counts'][key]+
                  groups['remaining']['counts'][key]+int(featured[key] is True))
        check(r['by_delay'][delay]==dict(bound_runs=4,
              earlier_other_registration=sum(x['clean'] for x in p.values()),
              earlier_other_success=sum(x['prior_finish'] for x in p.values())))
    o=read('overlap386')
    check(sum(o['routine'].values())==sum(o['context'].values())==88)
    check(o['minimum_covered_routine_for_default_q1']==84 and o['shortfall']==76)
    print('386: 213 registrations, 26 eligible, 14 publication steps, 4 attempts, 12 registry records')


if __name__=='__main__':
    main()
