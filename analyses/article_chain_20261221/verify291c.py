"""Audit paired gains and worst-case gates without replaying the source logs."""
import json
from collections import Counter
from pathlib import Path
import hashlib

HERE = Path(__file__).parent


def check(ok):
    if not ok:
        raise ValueError('inconsistent post hoc aggregates')


def verify():
    res = json.loads((HERE/'score291c.json').read_bytes())
    original = json.loads((HERE/'score291b.json').read_bytes())
    check(res['forecast']==original['forecast'])
    for filename,digest in res['code'].items():
        p = HERE/filename
        if filename.startswith('phase_'):
            p = HERE.parent.parent/'experiments'/'article2-attack-state-lab-v02'/filename
        check(hashlib.sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==digest)
    check(res['details'].keys()==original['results'].keys())
    groups = []
    for key,v in res['details'].items():
        flags = []
        prev = original['results'][key]['joint81']['cells']
        for q,w in enumerate(v['limits']):
            flag = w[4][0]>0 and w[0][1]*5>=w[0][0]*4 and w[2][2]*20<=w[2][0]
            flags.append(flag)
            a = prev['q'+str(q)]
            b = v['cells']['q'+str(q)]
            r = Counter(v['cells'].get('refine_q'+str(q),{}))
            check(b['n']==a['n'] and b['correct']==a['correct']+r['correct'])
            check(b['excluded']==a['excluded']+r['new_error'])
            check(r['wrong']+r['correct']==r['n'] and r['new_error']<=r['wrong'])
            check(b['wrong']+b['ambiguous']+b['correct']==b['n'])
        check(flags==v['by_phase'] and v['passed']==all(flags))
        groups.append(all(flags))
    check(sum(groups)==res['conditions'])
    for k,t in res['cells'].items():
        total = Counter()
        for v in res['details'].values():
            total.update(v['cells'].get(k,{}))
        check(total==t)
    for name,ctrl in res['criteria'].items():
        p = original['totals'][name]
        check(ctrl['no_q0_growth']==all(v['cells']['worst_q0'][name]<=0
                                        for v in res['details'].values()))
        check(ctrl['more_conditions']==(sum(groups)>p['conditions']))
        check(ctrl['more_pairs']==(res['cells']['pairs']['correct']>p['cells']['pairs']['correct']))
        check(ctrl['first']==(res['cells']['first']['correct']>=p['cells']['first']['correct']))
    check(res['accepted']==all(all(v.values()) for v in res['criteria'].values()))
    print('Checked',sum(groups),'of',len(groups),'passing, accepted:',res['accepted'])


if __name__=='__main__':
    verify()
