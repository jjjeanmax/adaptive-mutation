"""Passive two-clock bounds for archived client acknowledgements. No stand imports."""
from collections import Counter
import json
from pathlib import Path
import sys

from pairs166 import LIMIT, HERE, prefix150
from trial157 import LABELS, TRIAL, audit, bound, event, need, one, read_path, sha


def offset(point, accepted, sent, answered):
    """Bounds on time from client answer to point, before clock tolerance."""
    need(all(type(v) is int for v in (point, accepted, sent, answered)) and sent <= answered)
    # Client send <= recipient registration <= client answer.
    hi = point - accepted
    return hi - (answered - sent), hi


def classify(bounds, tolerance):
    """Independent absolute tolerance per stamp, strict order on both sides."""
    low, high = bounds
    need(low <= high and type(tolerance) is int and tolerance >= 0)
    if low > 4*tolerance:
        return 'prior'
    if high < -2*tolerance:
        return 'later'
    return 'unknown'


def clock(rows):
    timer = rows[0]['clocks']['perf_counter']
    need(timer['monotonic'] and not timer['adjustable'] and timer['resolution_ns'] == 100)
    need(timer['implementation'] == 'QueryPerformanceCounter()')
    need(all(x['clock_id']==rows[0]['clock_id'] and x['seq']==i
             for i,x in enumerate(rows,1)))
    need(all(x['perf_ns'] <= y['perf_ns'] for x,y in zip(rows,rows[1:])))


def joined(client, recipient, task):
    """Retrospective link. Only a client send linked back to a real part counts."""
    rows = bound(client, task)
    answers = [x for x in rows if x['event']=='answer' and x['action']=='attempt']
    sends = [x for x in rows if x['event']=='send' and x['action']=='attempt']
    parts = [x for x in bound(recipient,task) if x['event']=='part']
    need(len(answers)==len(sends)==3 and [x['part'] for x in parts]==[1,2,3])
    triples = []
    for part in parts:
        ans = one(x for x in answers if x['ack_seq']==part['seq'])
        send = one(x for x in sends if x['seq']==ans['send_seq'])
        need(ans['status']==200 and ans['recipient_clock_id']==part['clock_id'])
        need(send['clock_id']==ans['clock_id'] and send['seq']<ans['seq'])
        need(send['part']==ans['part']==part['part'] and send['tick']==ans['tick']==part['tick'])
        need(send['payload_sha256']==part['payload_sha256'])
        triples.append((part['perf_ns'],send['perf_ns'],ans['perf_ns']))
    return triples


def summarize(blocks, tolerance):
    result = {}
    for point in ('cut','snapshot'):
        counts, groups = Counter(prior=0,later=0,unknown=0), Counter()
        prior, later = [], []
        for tasks in blocks:
            sides = {}
            for role,(stamps,parts) in tasks.items():
                states = []
                for item in parts:
                    lo,hi = offset(stamps[point],*item)
                    state = classify((lo,hi),tolerance)
                    states.append(state)
                    counts[state] += 1
                    if state=='prior':
                        prior.append(lo)
                    if state=='later':
                        later.append(-hi)
                sides[role] = 'unknown' if 'unknown' in states else str(states.count('prior'))
            groups['A'+sides['A']+'_B'+sides['B']] += 1
        result[point] = dict(counts=counts, by_block=groups,
            min_prior_ns=min(prior,default=None), min_later_ns=min(later,default=None))
    return result


def measure(root, manifest):
    prefix150.verify(manifest)
    stem = Path(root)/'stage2_trial_20261225'
    raw = read_path(str(stem)+'_evidence.zip')
    previous = audit(raw,Path(str(stem)+'_SHA256SUMS.json').read_bytes())
    need(previous==json.loads((HERE/'trial157.json').read_bytes()))
    blocks = []
    for run in json.loads(raw['runs.json'])['runs']:
        folder = run['run']+'/'
        def journal(path):
            src = one(v for k,v in raw.items() if k.startswith(folder+'journals/'+path)
                      and k.endswith('.jsonl'))
            return [json.loads(line) for line in src.splitlines()]
        coord,rec = journal('coordinator'),journal('recipient-')
        clock(rec)
        for block in (x['block'] for x in coord if x['event']=='declare_block'):
            start = event(rec,'clock_start',block)['perf_ns']
            obs = event(rec,'observe',block)['perf_ns']
            need(start+LIMIT<=obs<start+LIMIT+200_000_000)
            stamps = dict(cut=start+LIMIT,snapshot=obs)
            tasks = {}
            for task in (x for x in coord if x['event']=='declare' and x['block']==block):
                client = journal('client-'+task['task']+'.jsonl')
                clock(client)
                role = LABELS[task['side']]
                need(role not in tasks)
                tasks[role] = stamps,joined(client,rec,task)
            need(set(tasks)=={'A','B'})
            blocks.append(tasks)
    need(len(blocks)==144)
    return dict(source=TRIAL,cut_ns=LIMIT,blocks=len(blocks),controller_receipt_ns=None,
                per_stamp_ns={str(u):summarize(blocks,u) for u in (0,100,100_000)})


if __name__=='__main__':
    text = json.dumps(measure(*sys.argv[1:3]),indent=2,sort_keys=True)+'\n'
    filename = HERE/'ack178.json'
    if sys.argv[3:]==['--write']:
        with filename.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    else:
        need(len(sys.argv)==3 and text==filename.read_text('utf-8'))
    print('matched',sha(text.encode()))
