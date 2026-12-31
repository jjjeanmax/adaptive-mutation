"""Offline audit of 415 reports and causal controls. Reads no archives."""
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import hot415
import obs415
import capture415b as test
from hot415 import check


def load(name):
    return json.loads((HERE / (name+'.json')).read_bytes())


def audit_hot():
    h = load('hot415')
    check((h['tasks'],h['new_tasks'],h['events'],h['taken'])==(128,123,527,260))
    c = h['counts']
    check(c['MAPPED'] + c['VALIDATED'] + c.get('INVALIDATED',0)==266)
    check(c['review_after_mapping']==c['different_review_account']==126)
    check(c['chain_VALIDATED']==125 and c['no_take']==12)
    complete = h['scores']['complete']
    for group,n in [('mapping',129),('validation',137),('multiple',141),
                    ('new_mapping',124),('new_validation',132)]:
        check(complete[group][1]==[n,0,0])
        for case in h['scores'].values():
            check(all(sum(method)==n for method in case[group]))
    for key in ('silent','gap'):
        data = [h['scores'][key+str(j)] for j in range(4)]
        for m in (1,2):
            outcomes = [[sum(s[r][m][k] for r in ('mapping','validation'))
                         for k in range(3)] for s in data]
            print(key,h['order'][m],outcomes)
            check(all(sum(o)==266 for o in outcomes))
            if key=='gap' and m==2:
                check(not any(o[1] for o in outcomes))
    check(sum(h['scores']['gap'+str(j)]['last_take_lost'][2][2] for j in range(4))==266)


def audit_obs():
    f=load('obs415')
    sequence = f['summary']
    check([s['revision'] for s in sequence]==list(range(78,98)))
    matched = [s for s in sequence if 'early' in s]
    check(len(matched)==19 and all(s['early'] and s['confirms'] for s in matched))
    check(all(s['past_identical']==s['reuse_prior'] for s in matched))
    check(sum(bool(s['past_identical']) for s in matched)==5)
    check(sum(bool(s['past_identical']) for s in sequence)==6)
    check(f['total']['accepted_late']==sum(s['lag_s']>0 for s in matched)==16)
    check(sum(s['lag_s']==0 for s in matched)==3)
    by_id={s['revision']:s for s in sequence}
    check(by_id[87]['lag_s']==24013 and by_id[88]['reuse_prior']==[84,87])
    check(by_id[90]['same_version_different']==[88,89])
    for n in (84,85,86):
        s=by_id[n]
        check(s['profile']==dict(by_user=2,by_group=2,by_project=1))
        check(s['all_distinct_from_creator'] and s['last_margin_s']==1)
    for disallowed in ('source/Base:System/xz/xz.tar.gz', 'source/openSUSE:Factory/xz?rev=1/xx',
                       'request/1?view=diff'):
        check(not obs415.ALLOWED.fullmatch(disallowed))


def controls():
    t=datetime(2026,1,1,tzinfo=timezone.utc)
    def row(j):
        return [(t+timedelta(milliseconds=j*20),'LOCKED_FOR_MAPPING',j//2,None),
                (t+timedelta(seconds=30+j),'STATE_CHANGE',j//2,'MAPPED')]
    docs = {j:row(j) for j in range(12)}
    base = test.forecast(docs)
    first = hot415.forward(docs,hot415.losses(docs),None,False)
    for seq in docs.values():
        seq[-1] = seq[-1][:2]+(77,'INVALIDATED')
    check(test.forecast(docs)==base)
    check(hot415.forward(docs,hot415.losses(docs),None,False)==first)
    check(all(len(x['records'])==12 for x in base.values()))
    docs[0].append((docs[0][-1][0],'LOCKED_FOR_VALIDATION',0,None))
    check(test.forecast(docs)['full']['records'][0][2]==[None]*6)
    check(hot415.forward(docs,{},None,False)[0,1]==[None]*3)
    # A new take in another task at the same timestamp cannot be a witness.
    docs[1][0]=(t,)+docs[1][0][1:]
    check(test.forecast(docs)['p4_1']['records'][1][2]==[None]*6)
    # The current state and its author are not features in either replay.


def audit_b():
    result=load('results415b')
    diag=load('diagnose415b')
    seal=load('seal415b')
    check(result['n']==seal['tasks']==128 and seal['events']==501)
    check(result['roles']=={'mapping':128,'validation':119})
    check(result['reference']['chain_VALIDATED']==119)
    check(result['reference']['different_review_account']==119)
    check(set(result['scores'])==set(k for k,_,_ in test.experiment()))
    check(seal['blocks']==len(result['scores'])==13)
    for name,row in result['scores'].items():
        for role,by_arm in row['classes'].items():
            n=result['roles'][role]
            for arm,c in by_arm.items():
                check(sum(c[:3])==n and min(c)>=0 and len(c)==5)
                if name=='full':
                    check(c==[n,0,0,0,0])
                if arm in ('recent','same_role','previous'):
                    rev=by_arm['revoke']
                    check([c[0]-rev[0],c[1]-rev[1],rev[2]-c[2]]==[c[3],c[4],c[3]+c[4]])
            if name=='full':
                continue
            c=by_arm['recent']
            check(c==by_arm['same_role'] and c[1]==0 and c[4]==0)
            if role=='mapping':
                check(c[3]==0 and c[0]*5<4*n)
            else:
                check(c[3]>=16 and c[0]*5>=4*n)
                d=diag['parts'][name]
                check(d['restored']=={'validation':c[3]})
                check(d['observable_majority']=={'wrong':c[3]})
    check(diag['unique_recovered_roles']==dict(validation=94))
    check((diag['worker_roles'],diag['top'])==(5,43))
    for k in ('p4_', 'p8_'):
        rows=[v['classes'] for n,v in result['scores'].items() if n.startswith(k)]
        for a in test.ARMS:
            grouped=[[sum(x[r][a][j] for r in x) for j in range(5)] for x in rows]
            print(k,a,[(min(col),max(col)) for col in zip(*grouped)])
    check(sum(v['classes']['validation']['recent'][3]
              for k,v in result['scores'].items() if k.startswith('p4_'))==94)


if __name__=='__main__':
    controls()
    audit_hot()
    audit_obs()
    audit_b()
    print('415, 415B: arithmetic, missingness and outcome substitution controls OK')
