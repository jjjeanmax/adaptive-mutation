"""Post-hoc timing bounds for 321T. Only reads the frozen measurement and archive."""
from collections import Counter, defaultdict
from pathlib import Path
from statistics import median
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import verify321t as v
from verify321t import ns, require

DEST = HERE/'diagnose321t.json'


def windows(rec, indices, views):
    """Match hidden HTTP calls to authorizations only on the evaluation side."""
    direct = [e for e in rec['events'] if e['source']=='http' and e['target']!='peer'
              and ns(e['received_s'])<ns(rec['observation_end_s'])]
    approvals = [e for e in rec['events'] if e['source']=='auth' and e['success']
                 and e['session_binding_status']=='actual_server_request_session'
                 and e['server_session_before_id']!=e['server_session_after_id']]
    lookup = {e['request_id']:e for e in approvals}
    require(len(lookup)==len(approvals) and len(views)==len(direct),'coverage')
    replies = {e['actual_response_binding']['request_id']:e for e in rec['clients']}
    hidden = set(range(len(direct)))-set(indices)
    direct_tokens = {e['request_id'] for e in direct}
    require(set(lookup) & direct_tokens=={direct[j]['request_id'] for j in hidden},'hidden')
    totals = defaultdict(Counter)
    for j in sorted(hidden):
        e = direct[j]
        auth = lookup[e['request_id']]
        require(all(e[k]==auth[k] for k in ('server_session_before_id',
                    'server_session_after_id','target_scope_id')),'binding')
        at,used,back = ns(auth['received_s']),ns(e['received_s']),ns(replies[e['request_id']]['time_s'])
        require(at<=used<=back,'order')
        q = views[j][0]
        for label in ('all', str(q)):
            totals[label].update(n=1,before_http=int(at<used), before_return=int(at<back),
                http_before_return=int(used<back), same_time=int(at==back))
    return totals


def describe(s):
    x = sorted(s)
    return dict(n=len(x),median=median(x),p95=x[(95*len(x)-1)//100],min=min(x),max=max(x))


def audit(root):
    data = v.decode()
    v.order.provenance(root)
    groups = defaultdict(Counter)
    health = {}
    times = defaultdict(list)
    for i,rec in enumerate(v.m.source(root)):
        if i not in v.old.FULL:
            continue
        indices, views, _ = v.labels(rec)
        spans = windows(rec,indices,views)
        for q,b in spans.items():
            groups[q].update(b)

        n = sum(q==0 for q,_ in views)
        vis = sum(views[j][0]==0 for j in indices)
        goal = (n*4+4)//5
        need = []
        for m in v.old.MODES:
            hit = 0
            for j,r in zip(indices,data.pop((i,m)),strict=True):
                hit += int(views[j][0]==0 and r[11]==1)
                before = r[4]
                decision = r[5]-r[4]
                receiver = r[8]-r[5]
                limit = min(r[:4])
                require(before+decision+receiver==r[8],'partition')
                for t in ('all','deferred' if r[13] else 'other'):
                    for k,val in (('start',before),('decision',decision),('receiver',receiver),
                                  ('registered',r[8]),('controls',limit)):
                        times[t+'/'+k].append(val)
                    groups['work/'+t].update(n=1,now=int(r[8]<limit),
                        decision_only=int(decision<limit),
                        no_receiver_cost=int(r[5]<limit),
                        no_decision_cost=int(before+receiver<limit))
            need.append(goal-hit)
        health[str(i)] = dict(q0=n, visible=vis, target=goal,
            gap_ideal=max(0,goal-vis),gap_current_min=min(need),gap_current_max=max(need),
            auth_before_return=spans['0']['before_return'])
    require(not data and groups['all']['n']==386 and groups['work/all']['n']==94325,'volume')
    scores = json.loads((HERE/'scores321t.json').read_bytes())['totals']['primary/0']
    n = scores['n']+scores['missing']
    target = (n*4+4)//5
    require(sum(h['visible'] for h in health.values())*len(v.old.MODES)==scores['n'],'visible')
    cap = dict(q0=n,target=target,ideal_gap=target-scores['n'],
               current_gap=target-scores['correct'],current_clock_gap=target-scores['correct_in_250'],
               ideal_gap_separate=sum(h['gap_ideal'] for h in health.values())*len(v.old.MODES),
               possible_extra_before_return=groups['0']['before_return']*len(v.old.MODES))
    return dict(seal=v.SEAL, clocks_ns={k:describe(x) for k,x in times.items()},
                counts=groups, by_record=health, bound=cap)


if __name__=='__main__':
    require(sys.argv[2:] in ([],['--write']),'usage')
    value = audit(Path(sys.argv[1]))
    if len(sys.argv)==3:
        with DEST.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(value,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    else:
        require(value==json.loads(DEST.read_bytes()),'report')
    print(value['bound'],value['counts']['0'],dict(value['counts']['work/all']))
