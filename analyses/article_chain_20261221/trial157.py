"""Recheck pilot 76, stage two, from the archived benign service journals."""
from collections import Counter
import json
from pathlib import Path
import sys

from main150 import (LABELS, SECOND, bound, check_client, delivery, event, forecast, one,
                     read_path, sha, verified)

PLAN = '78738daeebf9c07315db62c7e52c744313ff60a587c9ed7e6f4f9a8eff55a673'
PROGRAM = '1fcbbaa7dd1a3d600246209e2a0ea18386f9e8d1b1fd6ad2fb40b7055bd2050c'
TRIAL = 'be9d2694059db89def99118528f57277a3c34c4a11de6ae868e0e182d84c764e'


def need(test):
    if not test:
        raise ValueError('inconsistent stage 2 evidence')


def digest(obj):
    return sha((json.dumps(obj, sort_keys=True, separators=(',', ':'))+'\n').encode())


def check_packet(est, obs, decision, decl, rec, start):
    msg, reply = est['input'], est['reply']
    need(est['input_sha256'] == digest(msg) and est['reply_sha256'] == digest(reply))
    need(msg['session'] == reply['session'])
    need(start['seq'] < obs['seq'] and obs['line_clock']['start_seq'] == start['seq'])
    need(msg['until_ns'] == reply['until_ns'] == obs['line_clock']['until_ns']
         == obs['perf_ns']-start['perf_ns'])
    need(set(msg) == {'session','tasks','until_ns'})
    need(all(len(x) == 2 for x in (obs['tasks'], msg['tasks'], reply['tasks'], est['labels'],
                                   est['aliases'], decl, decision['package']['tasks'])))
    need(set(est['aliases'].values()) == {d['key'] for d in decl})
    actual, phases = {}, {}
    for d in decl:
        role = LABELS[d['side']]
        k = d['key']
        alias = one(a for a, key in est['aliases'].items() if key == k)
        task = one(t for t in obs['tasks'] if all(t[f] == d[f] for f in ('session','task','operation')))
        packet = one(t for t in decision['package']['tasks'] if t['key'] == k)
        prior = [r for r in bound(rec,d) if r['seq'] < obs['seq']]
        rows = [dict(seq=r['seq'],bytes=r['line_bytes'],
                     occurred_ns=r['end_perf_ns']-start['perf_ns'],
                     received_ns=r['perf_ns']-start['perf_ns'])
                for r in prior if r['event']=='line' and r['bound'] and r['lf']]
        need(task['lines_complete'] and packet['lines_complete'] and rows == task['lines'] == packet['lines'])
        expect = [{f:v for f,v in r.items() if f!='seq'} for r in rows]
        need(one(t for t in msg['tasks'] if t['task']==alias) ==
             dict(task=alias,complete=True,events=expect))
        label = one(t for t in est['labels'] if t['key']==k)
        out = one(t for t in reply['tasks'] if t['task']==alias)
        need(label['label']==out['label'] and label['reason']==out['reason'])
        phases[k] = label['phase']
        parts = [r['part'] for r in prior if r['event']=='part']
        need(parts in ([1,2], [1,2,3]))
        state = 'running' if len(parts)==2 else 'completed'
        actual[role] = dict(state=state, phase=phases[k], reason=label['reason'],
                            count=sum(e['received_ns']<800_000_000 for e in rows))
    need(set(actual) == {'A','B'})
    return actual, phases


def actions(decision, phases):
    alternatives = {}
    need(len(decision['shadow'])==3)
    for rule in decision['shadow']:
        name = rule['mode']
        choices = {a['key']:a['action'] for a in rule['actions']}
        need(len(rule['actions'])==2 and set(choices)==set(phases))
        need(all(a['phase']==(phases[a['key']] if name=='F' else None) for a in rule['actions']))
        alternatives[name] = choices
    need(set(alternatives)==set('KPF'))
    need(decision['assigned']==one(r['actions'] for r in decision['shadow']
                                   if r['mode']==decision['pilot_mode']))
    need(set(alternatives['K'].values())=={'no_change'})
    return alternatives


def audit(data, manifest):
    verified(data, manifest, TRIAL)
    plan, runs = (json.loads(data[n+'.json']) for n in ('plan','runs'))
    need(runs['run_kind']=='trial' and plan['stage']==runs['stage']==2)
    need(sha(data['plan.json'])==runs['plan_sha256']==PLAN and len(runs['runs'])==48)
    need(runs['estimator']['program_sha256']==PROGRAM)
    results, elapsed, spent, seen = Counter(), [], [], set()
    for run in runs['runs']:
        need(run['completed'] and run['error'] is None and len(run['blocks'])==3)
        need(all(c['returncode']==0 for c in run['children']))
        folder = run['run'] + '/'

        def journal(path):
            name = one(k for k in data if k.startswith(folder+path) and k.endswith('.jsonl'))
            records = [json.loads(line) for line in data[name].splitlines()]
            need([e['seq'] for e in records]==list(range(1,len(records)+1)))
            need(len({r['clock_id'] for r in records})==1)
            return records

        coord, rec, srv, meter = (journal('journals/'+x) for x in ('coordinator','recipient-','service-','meter-'))
        ctl, exe, fore = (journal('loop/'+x+'-') for x in ('controller','executor','forecaster'))
        need(all(e['event'] in ('start','close') for e in exe))
        need(not any(e['event']=='rotation' for e in rec))
        for b in run['blocks']:
            key = b['control']
            need(key not in seen)
            seen.add(key)
            spec = one(p for p in plan['blocks'] if p['control']==key)
            d = one(r for r in coord if r['event']=='declare_block' and r['control']==key)
            block = d['block']
            mode = spec['mode']
            need(all(d[k]==spec[k] for k in ('control','policy','cell','b_state','rate','position','triple')))
            need(d['pilot_mode']==b['mode']==mode and b['order']==spec['position'])
            need(run['triple']==spec['triple'])
            decl = [e for e in coord if e['event']=='declare' and e['block']==block]
            obs = event(rec,'observe',block)
            t0, received, est, decision = (event(ctl,k,block) for k in
                                          ('decide_received','observe_received','estimate','decision'))
            need(t0['seq']<received['seq']<est['seq']<decision['seq'])
            need(est['status']=='ok' and est['program_sha256']==PROGRAM)
            need(est['observe_id']==obs['observe_id'] and obs['observe_id'] in decision['inputs'])
            need(decision['diagnostic_reference'] is None and decision['pilot_mode']==mode)
            need(decision['policy']==spec['policy'])
            stats, phases = check_packet(est,obs,decision,decl,rec,event(rec,'clock_start',block))
            need(stats['B']['state']==d['b_state'])
            alt = actions(decision,phases)
            ans = event(coord,'decide_reply',block)
            need(ans['decision_id']==decision['decision_id']==run['decisions'][key]['decision_id'])
            need(ans['executed'] is decision['execute'] is run['decisions'][key]['executed'] is False)
            need({a['key']:a['action'] for a in ans['actions']}==alt[mode])
            results['executed'] += int(ans['executed'])
            results['F_same_as_K'] += alt['F']==alt['K']
            results['F_same_as_P'] += alt['F']==alt['P']
            results[mode+'/blocks'] += 1
            results[mode+'/propose_change'] += 'switch_variant' in alt[mode].values()
            elapsed.append(decision['perf_ns']-t0['perf_ns'])
            spent.append(est['elapsed_ns'])
            results['decision_within250'] += elapsed[-1]+ctl[0]['clocks']['perf_counter']['resolution_ns']<=SECOND//4
            skip = event(ctl,'not_executed',block)
            need(skip['reason']=='trial' and skip['decision_id']==decision['decision_id'])
            need(skip['seq']>decision['seq'])
            fc = forecast(srv,event(fore,'load_forecast',block),event(ctl,'forecast_received',block),decision,spec['rate'])
            results['one_counter_covered'] += fc['covered']
            planned = [e for e in meter if e.get('block')==block and e['event']=='request' and e['planned']]
            need(len(planned)==8)
            results['planned'] += len(planned)
            results['meter_within100'] += sum(e['status']=='ok' and e['latency_ns']+e['latency_uncertainty_ns']
                                              <=SECOND//10 for e in planned)
            for task in decl:
                role = LABELS[task['side']]
                stat = stats[role]
                prefix = role+'/'+stat['state']+'/'
                label = stat['phase'] or 'unknown'
                results[prefix+label] += 1
                results[prefix+label+'/'+stat['reason']] += 1
                results[prefix+'rows/'+str(stat['count'])] += 1
                results[mode+'/'+prefix+label] += 1
                results[spec['rate']+'/'+prefix+label] += 1
                results[mode+'/'+spec['rate']+'/'+prefix+label] += 1
                client = journal('journals/client-'+task['task']+'.jsonl')
                results['client_answers'] += check_client(client,rec,task)
                outcome = delivery(rec,coord,task)
                results[role+'/delivered'] += outcome['delivered']
                results[mode+'/'+spec['cell']+'/'+role+'/delivered'] += outcome['delivered']
                results[mode+'/'+spec['cell']+'/'+role+'/renewals'] += outcome['renewals']
    need(len(seen)==len(plan['blocks'])==144 and min(spent)>0 and min(elapsed)>0)
    return dict(kind='trial', source=TRIAL, plan=PLAN, program=PROGRAM, counts=dict(results),
                decision_ns=[min(elapsed),max(elapsed)], estimate_ns=[min(spent),max(spent)])


if __name__=='__main__':
    if len(sys.argv)!=3:
        sys.exit('usage: trial157.py DIRECTORY_OR_ARCHIVE SHA256SUMS.json')
    print(json.dumps(audit(read_path(sys.argv[1]),Path(sys.argv[2]).read_bytes()),sort_keys=True,indent=2))
