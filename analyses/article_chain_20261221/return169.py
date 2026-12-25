"""Bounds from causal order and local elapsed times only. No actuation."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from pairs166 import LIMIT, HERE, prefix150
from pilot132 import DUE, at_use
from trial157 import TRIAL, audit, event, need, one, read_path, sha


def envelope(coord, recipient, ctl, block):
    start, reply, send, end = (event(coord, k, block) for k in (
        'clock_start_sent','clock_start_reply','decide_sent','decide_reply'))
    origin, obs = (event(recipient,k,block) for k in ('clock_start','observe'))
    recv, seen, estimate, choice, skip, stop = (event(ctl,k,block) for k in (
        'decide_received','observe_received','estimate','decision','not_executed','estimator_end'))
    for events in ((start,reply,send,end), (origin,obs), (recv,seen,estimate,choice,skip,stop)):
        need(len({e['clock_id'] for e in events}) == 1)
        need(all(a['seq']<b['seq'] and a['perf_ns']<=b['perf_ns'] for a,b in zip(events,events[1:])))
    need(reply['reply_status']==seen['reply_status']==200 and end['reply_status']=='ok')
    need(start['start_id']==origin['start_id']==reply['start_id'])
    need(reply['recipient_clock_id']==origin['clock_id'] and reply['clock_start_seq']==origin['seq'])
    need(start['message_sha256']==origin['message_sha256'])
    need(send['message_sha256']==recv['message_sha256'])
    need(not send['execute'] and not choice['execute'] and not end['executed'])
    need(seen['recipient_clock_id']==obs['clock_id'] and seen['observe_seq']==obs['seq'])
    need(seen['observe_id']==obs['observe_id']==estimate['observe_id'])
    need(seen['snapshot_sha256']==obs['snapshot_sha256'])
    need(end['controller_clock_id']==choice['clock_id'])
    need(end['decision_id']==choice['decision_id']==skip['decision_id'])
    packet = json.dumps(choice['package'], sort_keys=True, separators=(',',':')).encode()
    need(sha(packet)==choice['package_sha256']==end['package_sha256'])
    need(not stop['killed'] and stop['returncode']==0)
    until = estimate['input']['until_ns']
    need(until==obs['perf_ns']-origin['perf_ns'] and LIMIT<=until<LIMIT+200_000_000)
    at_label = at_use(estimate['input'], estimate['reply'], estimate['elapsed_ns'])
    for alias,key in estimate['aliases'].items():
        label = one(t for t in estimate['labels'] if t['key']==key)
        need(all(label[k]==v for k,v in at_label[alias].items()))
        saved = one(t for t in choice['package']['tasks'] if t['key']==key)['label']
        need(saved['age_bound_ns']==label['age_bound_ns'] and saved['value']==label['label'])
    return start,reply,send,end,origin,obs,recv,seen,estimate,choice,skip,stop


def duration(a,b):
    need(a['clock_id']==b['clock_id'])
    return b['perf_ns']-a['perf_ns']


def interval(lower,upper):
    need(lower<=upper)
    if upper<DUE:
        return 'inside'
    if lower>=DUE:
        return 'outside'
    return 'overlap'


def measure(coord,recipient,ctl,block,*,resolution=None):
    a,b,c = (log[0]['clocks']['perf_counter'] for log in (coord,recipient,ctl))
    need(all(clock['monotonic'] and not clock['adjustable'] and
             clock['implementation']=='QueryPerformanceCounter()' for clock in (a,b,c)))
    u,v,w = (clock['resolution_ns'] for clock in (a,b,c))
    need(all(x==100 for x in (u,v,w)))
    if resolution is not None:
        need(resolution in (0,100_000))
        u = v = w = resolution
    start,reply,send,end,origin,obs,recv,seen,est,choice,skip,stop = envelope(
        coord,recipient,ctl,block)
    elapsed = duration(send,end)
    chosen = duration(recv,choice)
    offset = duration(origin,obs)-LIMIT
    # From observation to choice is bracketed by the two controller events.
    age_hi = offset+duration(recv,choice)+v+w
    age_lo = offset+duration(seen,choice)-v-w
    # Absolute origins are not subtracted. The coordinator brackets the origin
    # at the recipient. The estimator subprocess is waited for before reply.
    hi = duration(start,end)-LIMIT+u
    lo = duration(reply,end)-LIMIT-u
    tighter = max(lo,offset+duration(seen,stop)-v-w)
    # The snapshot follows the coordinator request, hence no older than
    # its complete round trip plus the initial offset at the recipient.
    ceiling = min(hi,offset+elapsed+v+u)
    need(age_lo>=0 and age_hi<=hi and tighter<=ceiling)
    declared = event(coord,'declare_block',block)
    active = declared['b_state']=='running'
    steps = {}
    for task in (r for r in coord if r.get('block')==block and r['event']=='declare'):
        parts = [e for e in recipient if e.get('block')==block and e['event']=='part'
                 and all(e[f]==task[f] for f in ('session','task','operation'))]
        need([r['part'] for r in parts]==[1,2,3])
        before = parts[2]['seq']<obs['seq']
        side = task['side']
        need(before==(side=='additional' and not active))
        finish = duration(origin,parts[2])-LIMIT
        steps[side] = ('after_reply' if finish-v>ceiling else
                       'before_reply' if finish+v<tighter else 'indeterminate')
    need(set(steps)=={'regular','additional'})
    row = dict(to_choice=chosen, round_trip=elapsed, after_choice=duration(choice,stop),
               before_exit=duration(skip,stop), to_exit=duration(recv,stop),
               reply_age_hi=hi, reply_age_lo=lo, tightened_lo=tighter,tightened_hi=ceiling,
               choice_age_hi=age_hi,choice_age_lo=age_lo,
               at_classification=offset+est['elapsed_ns'])
    counts = Counter(blocks=1, on_time_controller=int(chosen+w<DUE),
                     on_time_coord=int(elapsed+u<DUE), late_coord=int(elapsed-u>=DUE),
                     late_before_exit=int(duration(recv,stop)-w>=DUE),
                     late_paired=int(elapsed-u>=DUE and duration(recv,stop)-w>=DUE))
    for k,out in [('choice',interval(age_lo,age_hi)), ('receipt',interval(lo,hi)),
                  ('tight',interval(tighter,ceiling))]:
        counts[k+'/'+out]+=1
    for side,out in steps.items():
        counts[side+'/'+out]+=1
    return row,counts,active,declared['pilot_mode']


def audit_time(root,manifest):
    prefix150.verify(manifest)
    stem = Path(root)/'stage2_trial_20261225'
    data = read_path(str(stem)+'_evidence.zip')
    check = audit(data,Path(str(stem)+'_SHA256SUMS.json').read_bytes())
    need(check==json.loads((HERE/'trial157.json').read_bytes()))
    groups = defaultdict(Counter)
    sensitivity = defaultdict(Counter)
    samples = defaultdict(list)
    for run in json.loads(data['runs.json'])['runs']:
        folder = run['run']+'/'
        def journal(path):
            src = one(v for k,v in data.items() if k.startswith(folder+path) and k.endswith('.jsonl'))
            return [json.loads(line) for line in src.splitlines()]
        journals = (journal('journals/coordinator'),journal('journals/recipient-'),
                    journal('loop/controller-'))
        for event_row in journals[0]:
            if event_row['event']!='declare_block':
                continue
            row,counts,live,mode = measure(*journals,event_row['block'])
            for step in (0,100_000):
                _,summary,_,_ = measure(*journals,event_row['block'],resolution=step)
                for k,v in summary.items():
                    if k.startswith(('choice/','tight/','receipt/')):
                        sensitivity[str(step)][k] += v
            for k,val in row.items():
                samples[k].append(val)
            for tag in ('all','running' if live else 'completed',mode):
                groups[tag].update(counts)
    need(groups['all']['blocks']==144 and groups['running']['blocks']==72)
    need(all(groups[m]['blocks']==48 for m in 'KPF'))
    # All groups are even. Median is stored as the sum of its central two observations.
    limits = {k:dict(min_ns=min(v),max_ns=max(v),twice_median_ns=sum(sorted(v)[71:73]))
              for k,v in samples.items()}
    return dict(source=TRIAL, counts=groups, times=limits, threshold_ns=DUE,
                resolution_sensitivity=sensitivity,
                script=sha(Path(__file__).read_bytes().replace(b'\r\n',b'\n')), execution=False)


if __name__ == '__main__':
    text = json.dumps(audit_time(*sys.argv[1:3]), indent=2, sort_keys=True)+'\n'
    filename = HERE/'return169.json'
    if sys.argv[3:] == ['--write']:
        with filename.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    else:
        need(len(sys.argv)==3 and text==filename.read_text('utf-8'))
    print('matched',sha(text.encode()))
