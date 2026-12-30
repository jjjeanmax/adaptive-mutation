"""Pilot 76 stage 2, local hash-pinned archive. python -I -B recipient338.py [--write]

Only a recipient prefix establishes visibility. Full client logs, payload hashes
and later events corroborate outcomes offline. Delivery is not a transition to q0.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
from statistics import median
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import main330 as src
from trial157 import digest, need

DUE = 250_000_000
TYPES = dict(open=200, probe=200, part=200, refusal=410, renewal=200)


def one(rows):
    row, = rows
    return row


def event(rows, kind):
    return one(r for r in rows if r['event'] == kind)


def own(rows, job):
    return [r for r in rows if all(r.get(k) == job[k] for k in
            ('run_id', 'block', 'session', 'task', 'operation'))]


def resolution(rows):
    clock = rows[0]['clocks']['perf_counter']
    need(clock['implementation'] == 'QueryPerformanceCounter()' and clock['monotonic']
         and not clock['adjustable'] and clock['resolution_ns'] > 0)
    return clock['resolution_ns']


def visibility(snapshot):
    """Uses the observation alone. A probe for part 3 does not acknowledge it."""
    parts = [r for r in snapshot['records'] if r['event'] == 'part' and r['status'] == 200]
    need([r['part'] for r in parts] in ([1, 2], [1, 2, 3]))
    return parts[2]['seq'] if len(parts) == 3 else None


def check_prefix(job, snap, prefix, origin, est, packet):
    records = [dict(seq=r['seq'], event=r['event'], part=r.get('part'),
                    tick=r.get('tick'), status=TYPES[r['event']], payload_bytes=r.get('payload_bytes'))
               for r in prefix if r['event'] in TYPES]
    need(records == snap['records'] == packet['records'])
    lines = [dict(seq=r['seq'], bytes=r['line_bytes'], occurred_ns=r['end_perf_ns']-origin,
                  received_ns=r['perf_ns']-origin) for r in prefix
             if r['event'] == 'line' and r['bound'] and r['lf']]
    need(snap['lines_complete'] and packet['lines_complete'] and
         lines == snap['lines'] == packet['lines'])
    alias = one(a for a, k in est['aliases'].items() if k == job['key'])
    actual = one(t for t in est['input']['tasks'] if t['task'] == alias)
    need(actual == dict(task=alias, complete=True,
                        events=[{k:v for k,v in x.items() if k != 'seq'} for x in lines]))
    return actual['events']


def validate_outcome(decl, coord, rec, client):
    """Join all attempts and receipts, including failed attempts, after freezing the prefix."""
    sent, confirmed = (event(own(coord, decl), k) for k in ('open_sent', 'open_confirmed'))
    first, covered = (event(rec, k) for k in ('open', 'deadline_covered'))
    need(decl['seq'] < sent['seq'] < confirmed['seq'] and confirmed['reply_status'] == 200)
    need(sent['message_sha256'] == decl['open_message_sha256'] == first['message_sha256'])
    need(confirmed['recipient_clock_id'] == first['clock_id'] and covered['open_seq'] == first['seq'])
    need(first['operation_type'] == decl['operation_type'] == 'deliver-3-parts')
    need(covered['since_open_mono_ns'] >= 3_000_000_000)
    cut = one(x for x in coord if x['event'] == 'client_cut' and x['task'] == decl['task'])
    need(cut['client_clock_id'] == client[0]['clock_id'] and cut['last_seq'] == len(client))
    need(own(client, decl) == client[1:] and client[-1]['event'] == 'done')
    parts = {p['part']:p['sha256'] for p in decl['parts']}
    need(set(parts) == {1, 2, 3} and len(decl['parts']) == 3)
    attempts = [r for r in rec if r['event'] in TYPES and r['event'] != 'open']
    sends, replies = ([x for x in client if x['event'] == k] for k in ('send', 'answer'))
    need(len(sends) == len(replies) == len(attempts))
    third, denied = None, False
    for r, s, a in zip(attempts, sends, replies):
        kind = r['event']
        need(s['seq'] == a['send_seq'] < a['seq'] and a['ack_seq'] == r['seq'])
        need(a['recipient_clock_id'] == r['clock_id'] and a['status'] == TYPES[kind])
        need(s['part'] == a['part'] == r.get('part') and s['tick'] == a['tick'])
        need(s['action'] == a['action'] == dict(part='attempt', refusal='attempt',
                                                probe='probe', renewal='renew')[kind])
        if kind in ('part', 'refusal'):
            need(r['tick'] == s['tick'] and s['payload_sha256'] == parts[r['part']])
        if kind == 'refusal':
            need(not denied and r['part'] == 3 and r['status'] == 410 and third is None)
            denied = True
        if kind == 'part':
            need(parts[r['part']] == r['payload_sha256'] and first['seq'] < r['seq'] < covered['seq'])
            if r['part'] == 3:
                third = r, s, a
    need([r['part'] for r in attempts if r['event'] == 'part'] in ([1, 2], [1, 2, 3]))
    need(third or denied)
    return third, denied


def audit(data):
    runs = json.loads(data['runs.json'])
    need(runs['run_kind'] == 'main' and runs['stage'] == 2 and len(runs['runs']) == 48)
    need(src.sha(data['plan.json']) == runs['plan_sha256'] == src.PLAN)
    total, lengths, patterns, outcomes = Counter(), Counter(), Counter(), Counter()
    delays = defaultdict(list)

    def interval(name, lo, hi):
        need(0 <= lo <= hi)
        delays[name+'_lo'].append(lo)
        delays[name+'_hi'].append(hi)
        total[name+('_within' if hi <= DUE else '_late' if lo > DUE else '_uncertain')] += 1

    for run in runs['runs']:
        need(run['completed'] and not run['error'])

        def journal(path):
            name = one(n for n in data if n.startswith(run['run']+'/'+path) and n.endswith('.jsonl'))
            rows = [json.loads(line) for line in data[name].splitlines()]
            need(all(r['seq'] == i and r['clock_id'] == rows[0]['clock_id']
                     for i, r in enumerate(rows, 1)))
            need(all(x['perf_ns'] <= y['perf_ns'] for x, y in zip(rows, rows[1:])))
            return rows

        coord, rec, ctl = map(journal, ('journals/coordinator', 'journals/recipient-', 'loop/controller-'))
        v, w = resolution(rec), resolution(ctl)
        observations = [r for r in rec if r['event'] == 'observe']
        need(len(observations) == len({o['block'] for o in observations}) == 3)
        for obs in observations:
            total['blocks'] += 1
            tasks = obs['tasks']
            frozen = [visibility(x) for x in tasks]
            co, ct = ([r for r in rows if r.get('block') == obs['block']] for rows in (coord, ctl))
            entry, seen, est, decision = (event(ct, k) for k in
                ('decide_received', 'observe_received', 'estimate', 'decision'))
            need(entry['seq'] < seen['seq'] < est['seq'] < decision['seq'])
            need(entry['message_sha256'] == event(co, 'decide_sent')['message_sha256'])
            need(seen['reply_status'] == 200 and seen['recipient_clock_id'] == obs['clock_id'])
            need(seen['observe_seq'] == obs['seq'] and est['observe_id'] == seen['observe_id'] == obs['observe_id'])
            need(seen['snapshot_sha256'] == obs['snapshot_sha256'] == src.sha(
                json.dumps(tasks, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()))
            need(est['status'] == 'ok' and est['program_sha256'] == src.PROGRAM)
            msg = est['input']
            need(set(msg) == {'session','tasks','until_ns'} and est['input_sha256'] == digest(msg))
            origin = rec[obs['line_clock']['start_seq']-1]
            need(origin['event'] == 'clock_start' and origin['block'] == obs['block'])
            need(msg['until_ns'] == obs['line_clock']['until_ns'] == obs['perf_ns']-origin['perf_ns'])
            packet = decision['package']
            need(packet['observe'] == dict(clock_id=obs['clock_id'], line_clock=obs['line_clock'],
                 observe_id=obs['observe_id'], observe_seq=obs['seq'], snapshot_sha256=obs['snapshot_sha256']))
            need(obs['observe_id'] in decision['inputs'] and decision['diagnostic_reference'] is None)
            decl = [e for e in co if e['event'] == 'declare']
            need(len(decl) == len(tasks) == len(msg['tasks']) == len(packet['tasks']) == 2)
            need({d['key'] for d in decl} == set(est['aliases'].values()) and len(est['aliases']) == 2)
            for snap, seq in zip(tasks, frozen):
                job = one(d for d in decl if all(d[k] == snap[k] for k in ('session','task','operation')))
                prefix = own(rec[:obs['seq']-1], job)
                lines = check_prefix(job, snap, prefix, origin['perf_ns'], est,
                    one(t for t in packet['tasks'] if t['key'] == job['key']))
                visible = seq is not None
                tag = 'visible' if visible else 'pending'
                total[tag] += 1
                lengths[tag+'/'+str(len(lines))] += 1
                need(all(x['received_ns'] < 800_000_000 for x in lines))
                need(all(t['request_ns'] == 800_000_000 for t in est['reply']['tasks']))
                patterns[tag+'/'+','.join(str(x['bytes']) for x in lines)] += 1
                total['probe_3_at_snapshot'] += any(
                    r['event'] == 'probe' and r['part'] == 3 for r in snap['records'])
                total['probe_3_without_delivery_at_snapshot'] += not visible and any(
                    r['event'] == 'probe' and r['part'] == 3 for r in snap['records'])
                # Elapsed time from recipient snapshot to controller decision.
                since_lo = max(0, decision['perf_ns']-seen['perf_ns']-w)
                since_hi = decision['perf_ns']-entry['perf_ns']+w
                if visible:
                    accepted = one(x for x in prefix if x['seq'] == seq)
                    age = obs['perf_ns']-accepted['perf_ns']
                    delays['observation'].append(age)
                    interval('to_observation', age-v, age+v)
                    # The observation is bracketed by controller entry and receipt.
                    # Subtract only same-clock readings. Assume stable rates in these short spans.
                    for name, row in (('receipt', seen), ('decision', decision)):
                        interval('to_'+name, age-v+max(0, row['perf_ns']-seen['perf_ns']-w),
                                 age+v+row['perf_ns']-entry['perf_ns']+w)
                # Offline validation starts here. No later event modifies visibility.
                client = journal('journals/client-'+job['task']+'.jsonl')
                third, denied = validate_outcome(job, co, own(rec, job), client)
                total['done'] += 1
                total['refused_3'] += denied
                total['delivered_3'] += bool(third)
                outcome = 'retry_success' if denied and third else 'refused_only' if denied else 'direct'
                outcomes[src.LABELS[job['side']]+'/'+tag+'/'+outcome] += 1
                if third:
                    hit, send, ack = third
                    need((hit['seq'] if hit['seq'] < obs['seq'] else None) == seq)
                    rtt = ack['perf_ns']-send['perf_ns']
                    delays[tag+'_third_attempt_rtt'].append(rtt)
                    delays[tag+'_done_after_client_ack'].append(client[-1]['perf_ns']-ack['perf_ns'])
                    total[tag+'_later_sends'] += any(x['event'] == 'send' and x['seq'] > ack['seq']
                                                      for x in client)
                    if visible:
                        # The receive-side acceptance is between client send and client reply.
                        ack_lo = age-v-rtt-resolution(client)
                        interval('client_ack_to_observation', ack_lo, age+v)
                        interval('client_ack_to_decision', ack_lo+since_lo, age+v+since_hi)
                    else:
                        # This check is retrospective. Later records were not in the snapshot.
                        lag = hit['perf_ns']-obs['perf_ns']
                        need(lag >= 0)
                        total['pending_accept_'+('after_decision' if lag-v > since_hi else
                            'before_decision' if lag+v < since_lo else 'order_uncertain')] += 1
                else:
                    need(not visible)
    need(total['blocks'] == 144 and total['done'] == 288)
    return dict(revision=src.REV, archive=src.ZIP, program=src.PROGRAM, due_ns=DUE,
                totals=total, input_event_counts=lengths, input_bytes=patterns, outcomes=outcomes,
                ns={k:dict(n=len(x), min=min(x), median=median(x), max=max(x)) for k,x in delays.items()})


if __name__ == '__main__':
    need(sys.argv[1:] in ([], ['--write']))
    result = audit(src.source())
    raw = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    output = HERE/'recipient338.json'
    if sys.argv[1:]:
        output.write_bytes(raw)
    else:
        need(output.read_bytes().replace(b'\r\n',b'\n') == raw)
    print(raw.decode())
