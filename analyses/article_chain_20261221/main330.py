"""Passive replay of the archived stage-two main series, local git objects only.

python -I -B main330.py [--write]
No code is imported from the evidence commit. All times are differences on
one participant's performance clock unless explicitly marked as age bounds.
"""
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
from statistics import median
import subprocess
import sys
import zipfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from main150 import LABELS, SECOND, bound, check_client, event, forecast, one, sha, verified, verify_use
from trial157 import PLAN, PROGRAM, actions, check_packet, need
from pilot132 import at_use

REV = 'feea2485b24dd84550a1e4bafb1c02b11962eb70'
FOLDER = 'analyses/claude_validation/common/pilot76_runs/stage2/main_20261229/'
ZIP = 'fc78c32e3027cfa62c9162631109638abe71fd600d3dd1f19ccc4a60d9808fbe'
LIST = '22a2f634ec234495633db7efdd27ba7b7d764dfacdc5711f58c8eafbabef2a52'
DUE = SECOND // 4


def source():
    def read(name):
        return subprocess.check_output(['git', '--no-lazy-fetch', 'show', REV+':'+FOLDER+name],cwd=HERE)
    blob = read('evidence.zip')
    need(sha(blob)==ZIP)
    with zipfile.ZipFile(BytesIO(blob)) as archive:
        need(len(archive.infolist())==len(set(archive.namelist()))==1874)
        need(sum(f.file_size for f in archive.infolist())==115391487)
        data = {n:archive.read(n) for n in archive.namelist()}
    verified(data,read('SHA256SUMS.json'),LIST)
    return data


def distribution(values):
    return dict(n=len(values),min=min(values),median=median(values),max=max(values))


def count_service(meter,srv,decl):
    n = 0
    for d in decl:
        rows = [e for e in bound(meter,d) if e['event']=='request' and e['planned']]
        need(len(rows)==4 and {r['request_id'] for r in rows}==set(d['request_ids']))
        for r in rows:
            tied = [e for e in bound(srv,d) if e.get('request_id')==r['request_id']]
            acc = event(tied,'accept',d['block'])
            ans = event(tied,'answer',d['block'])
            need(acc['seq']==ans['accept_seq'] and ans['reply_written'])
            need(r['latency_ns']==r['answered_perf_ns']-r['sent_perf_ns']>=0)
            n += r['status']=='ok' and r['latency_ns']+r['latency_uncertainty_ns']<=SECOND//10
    return n


def order(rec,d,out,summary):
    # A refused third attempt is not an accepted third part.
    own = bound(rec,d)
    rotate = [e for e in own if e['event']=='rotation']
    reject = [e for e in own if e['event']=='refusal']
    third = [e for e in own if e['event']=='part' and e['part']==3]
    need(len(reject)==out['rejected'] and len(third)==int(out['delivered']))
    base=LABELS[d['side']]+'_'
    summary[base+'third_refused'] += any(e['part']==3 for e in reject)
    if rotate:
        seq = one(rotate)['seq']
        summary[base+'rotation_prior_third_attempt'] += any(
            e['part']==3 and e['seq']>seq for e in reject+third) and not any(
                e['part']==3 and e['seq']<seq for e in reject+third)
        summary[base+'rotation_prior_third_accept'] += bool(third and seq<third[0]['seq'])
        summary[base+'rotation_no_third_accept'] += not third
        summary[base+'rotation_after_third_accept'] += bool(third and seq>third[0]['seq'])
    need(all(rotate and e['seq']>rotate[0]['seq'] for e in reject))


def bounds(coord,rec,ctl,block,times,summary):
    """Cross-process age follows causal intervals, never absolute clock subtraction."""
    resolution=[]
    for log in (coord,rec,ctl):
        clock = log[0]['clocks']['perf_counter']
        need(clock['implementation']=='QueryPerformanceCounter()' and
             clock['monotonic'] and not clock['adjustable'] and clock['resolution_ns']>0)
        resolution.append(clock['resolution_ns'])
    u,v,w=resolution
    start,reply,send,end=(event(coord,k,block) for k in (
        'clock_start_sent','clock_start_reply','decide_sent','decide_reply'))
    origin,obs=(event(rec,k,block) for k in ('clock_start','observe'))
    recv,seen,estimate,choice,ack,stop=(event(ctl,k,block) for k in (
        'decide_received','observe_received','estimate','decision','action_ack','estimator_end'))
    need(start['seq']<reply['seq']<send['seq']<end['seq'])
    need(ack['seq']<stop['seq'] and not stop['killed'] and stop['returncode']==0)
    need(start['start_id']==origin['start_id']==reply['start_id'])
    need(reply['clock_start_seq']==origin['seq'] and reply['recipient_clock_id']==origin['clock_id'])
    need(start['message_sha256']==origin['message_sha256'] and send['message_sha256']==recv['message_sha256'])
    need(obs['snapshot_sha256']==seen['snapshot_sha256'] and obs['seq']==seen['observe_seq'])
    need(end['controller_clock_id']==choice['clock_id'] and choice['package_sha256']==end['package_sha256'])
    expected=at_use(estimate['input'],estimate['reply'],estimate['elapsed_ns'])
    for alias,key in estimate['aliases'].items():
        label=one(t for t in estimate['labels'] if t['key']==key)
        need(all(label[k]==v0 for k,v0 in expected[alias].items()))
        saved=one(t for t in choice['package']['tasks'] if t['key']==key)['label']
        need(saved['age_bound_ns']==label['age_bound_ns'] and saved['value']==label['label'])
    limit=800_000_000
    need(all(t['request_ns']==limit for t in estimate['reply']['tasks']))
    offset=obs['perf_ns']-origin['perf_ns']-limit
    need(0<=offset<200_000_000)
    elapsed=end['perf_ns']-send['perf_ns']
    ranges={}
    for step,point in (('choice',choice),('ack',ack)):
        ranges[step]=(offset+point['perf_ns']-seen['perf_ns']-v-w,
                      offset+point['perf_ns']-recv['perf_ns']+v+w)
    ranges['coord_return']=(max(end['perf_ns']-reply['perf_ns']-limit-u,
                                 offset+stop['perf_ns']-seen['perf_ns']-v-w),
                            min(end['perf_ns']-start['perf_ns']-limit+u,
                                offset+elapsed+v+u))
    for step,(lo,hi) in ranges.items():
        need(0<=lo<=hi)
        category='inside' if hi<DUE else 'outside' if lo>=DUE else 'overlap'
        summary[step+'_age_'+category]+=1
        times[step+'_age_hi_ns'].append(hi)
        times[step+'_age_lo_ns'].append(lo)
    summary['coord_round_trip_within_250ms']+=elapsed+u<DUE


def audit(data):
    plan,runs = (json.loads(data[n+'.json']) for n in ('plan','runs'))
    need(runs['run_kind']=='main' and plan['stage']==runs['stage']==2)
    need(sha(data['plan.json'])==runs['plan_sha256']==PLAN and len(runs['runs'])==48)
    need(runs['estimator']['program_sha256']==PROGRAM)
    total, decisions = Counter(), Counter()
    cells, estimates, time = defaultdict(Counter), Counter(), defaultdict(list)
    observed = {}
    seen = set()
    for run in runs['runs']:
        need(run['completed'] and run['error'] is None and len(run['blocks'])==3)
        need(all(c['returncode']==0 for c in run['children']))
        folder = run['run'] + '/'

        def journal(path):
            name = one(k for k in data if k.startswith(folder+path) and k.endswith('.jsonl'))
            records = [json.loads(line) for line in data[name].splitlines()]
            need([e['seq'] for e in records]==list(range(1,len(records)+1)))
            need(len({e['clock_id'] for e in records})==1)
            need(all(a['perf_ns']<=b['perf_ns'] for a,b in zip(records,records[1:])))
            return records

        coord,rec,srv,meter = (journal('journals/'+k) for k in ('coordinator','recipient-','service-','meter-'))
        ctl,exe,fore = (journal('loop/'+k+'-') for k in ('controller','executor','forecaster'))
        need(not any(e['event']=='not_executed' for e in ctl))
        for b in run['blocks']:
            key = b['control']
            need(key not in seen)
            seen.add(key)
            spec = one(p for p in plan['blocks'] if p['control']==key)
            d = one(r for r in coord if r['event']=='declare_block' and r['control']==key)
            block,cell,mode = d['block'],d['cell'],d['pilot_mode']
            need(all(d[k]==spec[k] for k in ('control','policy','cell','b_state','rate','position','triple')))
            need(mode==b['mode']==spec['mode'] and b['order']==spec['position'])
            need(run['triple']==spec['triple'])
            path = f"blocks/block-{b['order']:03d}.json"
            record = json.loads(data[folder+path])
            log=event(coord,'block_file',block)
            need(sha(data[folder+path])==run['block_files'][path]==log['file_sha256'])
            need(log['file']==path and log['status']=='written' and record['block']==block)
            need(record['row']['integrity_accepted'] and record['row']['status']=='confirmed')
            decl = [e for e in coord if e['event']=='declare' and e['block']==block]
            obs = event(rec,'observe',block)
            t0,received,est,decision,ack = (event(ctl,k,block) for k in
                ('decide_received','observe_received','estimate','decision','action_ack'))
            need(t0['seq']<received['seq']<est['seq']<decision['seq']<ack['seq'])
            need(est['status']=='ok' and est['program_sha256']==PROGRAM)
            need(est['observe_id']==obs['observe_id'] and obs['observe_id'] in decision['inputs'])
            need(decision['diagnostic_reference'] is None and decision['pilot_mode']==mode)
            need(decision['policy']==spec['policy'])
            stats,phases = check_packet(est,obs,decision,decl,rec,event(rec,'clock_start',block))
            need(stats['B']['state']==d['b_state'] and stats['A']['state']=='running')
            alt = actions(decision,phases)
            need(run['decisions'][key]['executed'] and run['decisions'][key]['status']=='ok')
            need(run['decisions'][key]['decision_id']==decision['decision_id'])
            fc = forecast(srv,event(fore,'load_forecast',block),event(ctl,'forecast_received',block),decision,d['rate'])
            effects = verify_use(d,ctl,exe,rec,coord)
            measure = count_service(meter,srv,decl)
            latency = effects['elapsed_ns']
            time['controller_to_ack_ns'].append(latency)
            time['estimator_exchange_ns'].append(est['send_elapsed_ns'])
            age = max(y['age_bound_ns'] for y in est['labels'])
            time['max_label_age_bound_ns'].append(age)
            time['coordinator_round_trip_ns'].append(event(coord,'decide_reply',block)['perf_ns']-
                                                     event(coord,'decide_sent',block)['perf_ns'])
            f_changed=alt['K']!=alt['F']
            decisions.update(all_blocks=1, F_diff_K=int(f_changed), F_diff_P=int(alt['F']!=alt['P']),
                decision_at_high=int(fc['n']>=50), F_diff_K_high=int(f_changed and fc['n']>=50))
            row = Counter(blocks=1, controller_ack_within_250ms=int(effects['held']),
                          age_within_250ms=int(age<=DUE), forecast_covered=int(fc['covered']),
                          forecast_point_matches_side=int(fc['side']),forecast_separated=int(fc['separated']),
                          actual_side=int(fc['actual_side']),forecast_signed_error=fc['error'],
                          forecast_absolute_error=abs(fc['error']), workload_within_100ms=measure,
                          workload_requests=8, F_diff_K=int(f_changed))
            bounds(coord,rec,ctl,block,time,row)
            for task in decl:
                tag=LABELS[task['side']]
                check=stats[tag]
                label=check['phase'] or 'unknown'
                scope=tag+'/'+check['state']+'/'
                estimates[scope+label+'/'+check['reason']]+=1
                estimates[scope+'rows/'+str(check['count'])]+=1
                row[tag+'_estimate_'+label]+=1
                row['client_replies']+=check_client(journal('journals/client-'+task['task']+'.jsonl'),rec,task)
                part=effects[tag]
                for field in ('delivered','rotated','rejected','renewals'):
                    row[tag+'_'+field]+=part[field]
                if part['retry_ns'] is not None:
                    time[tag+'_retry_ns'].append(part['retry_ns'])
                order(rec,task,part,row)
            row['A_delivered_B_not_delivered']=int(row['A_delivered'] and not row['B_delivered'])
            row['same_with_all_workload_in_time']=int(row['A_delivered_B_not_delivered'] and measure==8)
            row['same_also_controller_in_time']=int(row['same_with_all_workload_in_time'] and effects['held'])
            row['A_any_refusal']=int(bool(row['A_rejected']))
            cells[cell+'/'+mode].update(row)
            total.update(row)
            observed[run['triple'],mode]=row,cell
    need(len(observed)==len(seen)==len(plan['blocks'])==144)
    need(all(cells[f'{cell}/{m}']['blocks']==12 for cell in ('c1','c2','c3','c4') for m in 'KPF'))
    # Paired trials use distinct executions under the same plan.
    pairs = defaultdict(Counter)
    for k in range(1,49):
        for x,y in ('KF','KP','PF'):
            (left,cell),(right,other) = observed[k,x],observed[k,y]
            need(cell==other)
            for measure in ('B_delivered','A_any_refusal','A_delivered_B_not_delivered','same_also_controller_in_time'):
                pairs[cell+'/'+x+y+'/'+measure][str(left[measure])+str(right[measure])]+=1
    return dict(revision=REV,archive=ZIP,list_sha256=LIST,program=PROGRAM,plan=PLAN,
                totals=total,forecasts=estimates,shadow=decisions,by_cell=cells,
                ns={k:distribution(v) for k,v in time.items()},paired_binary=pairs)


if __name__=='__main__':
    need(sys.argv[1:] in ([],['--write']))
    result = audit(source())
    encoded = (json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    output = HERE/'main330.json'
    if sys.argv[1:]:
        output.write_bytes(encoded)
    else:
        need(output.read_bytes().replace(b'\r\n',b'\n')==encoded)
    print(json.dumps({k:result[k] for k in ('totals','shadow','forecasts','ns')},sort_keys=True,indent=2))
