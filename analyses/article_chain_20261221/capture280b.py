"""Replay only verified arrivals at the frozen assessment instants."""
from pathlib import Path
import sys
import capture278 as c
from capture278 import HERE, LAB, check
from verify_usage_outcomes import INDEX, ROOT, MODES
from workflow_phase_review.task_usage import observe, ID
from workflow_phase_review.change_trial.eve_serial import TTL
from workflow_phase_review.evaluate import pinned, parse
from phase_request_commit_history import ARMS, ORDER, History


OUT = HERE/'forecasts280b.json'
COLUMN = {'id': 3, 'value': 5, 'none': 0}


def pins():
    paths = (Path(__file__), HERE/'PLAN280B.md', LAB/'phase_request_commit_history.py',
             LAB/'workflow_phase_review/task_usage.py', LAB/'workflow_phase_review/task_fields.py',
             HERE/'verify_usage_outcomes.py', HERE/'capture278.py')
    return {p.name:c.digest(p) for p in paths} | {'index': INDEX}


def series(folder, digests):
    def records(stem):
        for line in pinned(folder/(stem+'.jsonl'),digests[stem+'.jsonl']).splitlines():
            yield parse(line)

    public = parse(pinned(folder/'public.json',digests['public.json']))
    clock = iter(records('predictions'))
    clients = {peer: iter(records(peer)) for peer in ('reader','grant','executor','store')}
    events = iter(records('calls'))
    last = -1
    used = set()

    def take(peer, who):
        nonlocal last
        # The request, including the executor's experiment setting, is private.
        event = next(events)
        message = next(clients[peer])
        check(event['peer'] == peer and event['reply'] == message)
        check(all(message[k] == v for k,v in who.items()))
        check(last <= event['sent_ns'] <= event['arrived_ns'] and message['nonce'] not in used)
        used.add(message['nonce'])
        last = event['arrived_ns']
        return {k:event[k] for k in ('peer','sent_ns','arrived_ns','reply')}

    result = []
    for job in public['jobs']:
        h = History()
        lanes = [dict(session=job['session'], task=t) for t in job['tasks']]
        samples = []
        for v in (1,2):
            keys = []
            for lane in lanes:
                start = take('reader', dict(lane, version=v, op='begin'))
                keys.append({f:start['reply'][f] for f in ID})
            permits = [take('grant',k) for k in keys]
            for part in (1,2,3):
                for i, key in enumerate(keys):
                    read = take('reader',dict(key,op='deliver',parts=part))
                    sent = take('executor',dict(key,part=part))
                    saved = take('store',dict(key,part=part))
                    if part == 3:
                        continue
                    cut = next(clock)
                    check(all(cut[k] == val for k,val in key.items()) and cut['part'] == part)
                    tick = cut['tick_ns']
                    check(last < tick and (v,part,i) == ORDER[len(samples)])
                    last = tick
                    x = observe(key,part,(permits[i],read,sent,saved),tick,TTL)
                    check(x['valid'])
                    step = COLUMN[x['draft']], COLUMN[x['applied']]
                    masks = h.append(v,part,i,step)
                    check(63 not in masks)
                    samples.append([*step,masks])
        for lane in lanes:
            take('reader',dict(lane,op='close'))
        check(len(samples)==8)
        result.append(samples)
    check(len(result)==81 and len(used)==3726)
    check(all(next(it,None) is None for it in (events,clock,*clients.values())))
    return result


def capture():
    stamp = pins()
    digests = parse(pinned(ROOT/'index.json',INDEX))
    out = {mode:series(ROOT/mode,digests[mode]) for mode in MODES}
    check(stamp == pins())
    return dict(pins=stamp, arms=ARMS, series=out, corporate=None, delivery=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    raw = c.book.pack(capture())
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(OUT.read_bytes().replace(b'\r\n', b'\n') == raw)
    print(c.digest(OUT))
