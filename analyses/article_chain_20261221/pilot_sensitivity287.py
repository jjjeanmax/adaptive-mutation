"""Retrospective timing sensitivity only. Frozen model, existing passive archive."""
from collections import Counter, defaultdict
from copy import deepcopy
from itertools import combinations
import json
from pathlib import Path
import sys

import pilot132
from prefix154 import Trace
from score286p import ARCHIVE, sealed
from trial157 import LABELS, PROGRAM, need, one, sha

OUT = Path(__file__).with_name('sensitivity287.json')
MS = 1_000_000
TICK = pilot132.STEP
GAPS = (17, 19, 21, 23)
CLOCKS = ('occurred_ns', 'received_ns')


def ordered(rows):
    return all(0 <= r['occurred_ns'] <= r['received_ns'] < 800*MS for r in rows) and all(
        a['received_ns'] < b['occurred_ns'] for a, b in zip(rows, rows[1:]))


def shift(events, gap):
    """Move only both clocks of record 1. Registration delay and both tick indices fixed."""
    if type(gap) is not int or gap <= 0 or len(events) < 2 or not ordered(events):
        return None
    a, b = events[:2]
    delta = b['occurred_ns'] - gap*MS - a['occurred_ns']
    first = {**a, **{k: a[k]+delta for k in CLOCKS}}
    out = [first, *events[1:]]
    if first['occurred_ns'] < 100*MS or not ordered(out):
        return None
    if any(first[k]//TICK != a[k]//TICK for k in CLOCKS):
        return None
    return out


def packets(packet, alias):
    """None if any of the four paired variants fails the common support check."""
    pilot132.validate(packet)
    task = one(t for t in packet['tasks'] if t['task'] == alias)
    other = one(t for t in packet['tasks'] if t['task'] != alias)
    trials = {}
    if not task['complete'] or not other['complete']:
        return None
    for gap in GAPS:
        rows = shift(task['events'], gap)
        if rows is None:
            return None
        if any(rows[0]['received_ns'] >= e['occurred_ns'] for e in other['events']):
            return None
        pkt = deepcopy(packet)
        one(t for t in pkt['tasks'] if t['task'] == alias)['events'][0] = rows[0]
        pilot132.validate(pkt)
        trials[gap] = pkt
    return trials


def signature(t):
    return tuple(tuple(r[f] for f in ('event','part','status','tick','payload_bytes'))
                 for r in t['records'])


def cases(data):
    """Check that the targeted rows are service records, not data, at the snapshot."""
    for run in json.loads(data['runs.json'])['runs']:
        def journal(path):
            src = one(v for k, v in data.items() if k.startswith(run['run']+'/'+path)
                      and k.endswith('.jsonl'))
            return [json.loads(line) for line in src.splitlines()]
        coord = journal('journals/coordinator')
        ctl = journal('loop/controller-')
        rec = journal('journals/recipient-')
        for obs in (v for v in rec if v['event'] == 'observe'):
            block = obs['block']
            def select(event):
                return one(e for e in ctl if e.get('block') == block and e['event'] == event)
            est, decision = select('estimate'), select('decision')
            need(select('observe_received')['seq'] < est['seq'] < decision['seq'])
            need(decision['diagnostic_reference'] is None and not decision['execute'])
            signatures, keys, sizes = {}, {}, {}
            for task in obs['tasks']:
                dec = one(d for d in coord if d['event'] == 'declare' and d['block'] == block
                          and all(task[k] == d[k] for k in ('session','task','operation')))
                role = LABELS[dec['side']]
                need(dec['operation_type'] == 'deliver-3-parts')
                entry = one(t for t in decision['package']['tasks'] if t['key'] == dec['key'])
                need(task['records'] == entry['records'])
                need(all(r['seq'] < obs['seq'] and rec[r['seq']-1]['task'] == task['task']
                         for r in task['records']))
                ids = [rec[l['seq']-1]['record_seq'] for l in task['lines']]
                need(ids == [r['seq'] for r in task['records'][1:]])
                signatures[role] = signature(task)
                keys[role] = one(k for k,v in est['aliases'].items() if v == dec['key'])
                sizes[role] = tuple(l['bytes'] for l in task['lines'])
            need(len({t['session'] for t in obs['tasks']}) == 1)
            need(tuple(t[0] for t in signatures['B'][:4]) == ('open','probe','probe','probe'))
            need(all(v[0]=='part' for v in signatures['B'][4:]))
            ongoing = len(signatures['B']) == 6
            need(ongoing or len(signatures['B']) == 7)
            if ongoing:
                need(signatures['A'] == signatures['B'][:1]+signatures['B'][4:])
            yield (run['triple'], decision['pilot_mode'], ongoing, signatures, sizes,
                   est['input'], est['reply'], keys)


def describe(groups):
    counts = Counter()
    for rows in groups.values():
        need(len(rows) == 3 and {v['policy'] for v in rows} == set('KPF'))
        need(all(v['sig'] == rows[0]['sig'] and v['sizes'] == rows[0]['sizes'] for v in rows))
        counts['triples'] += 1
        counts['label_changes'] += len({v['label'] for v in rows}) > 1
        counts['reason_changes'] += len({v['reason'] for v in rows}) > 1
        counts['q0_'+str(sum(v['label']=='q0' for v in rows))] += 1
        if all(v['tick']==16 for v in rows):
            counts['before850'] += 1
            counts['changed_before850'] += len({v['label'] for v in rows}) > 1
        for a,b in combinations(rows, 2):
            k = ''.join(sorted((a['policy'],b['policy'])))
            diff = a['label'] != b['label']
            counts[k+'_different'] += diff
            if a['tick'] == b['tick']:
                counts['same_tick'] += 1
                counts['same_tick_different'] += diff
                if a['grid'] == b['grid']:
                    counts['same_grid'] += 1
                    counts['same_grid_different'] += diff
    return counts


def tag(row):
    return 'set' if row['label'] is None else 'q'+str(one(row['possible']))


def replay(packet, keys, expected=None):
    import live96
    trace = Trace(live96.Stream())
    reply = pilot132.estimate(trace,packet)
    if expected is not None:
        need(reply == expected)
    output = {}
    for role, alias in keys.items():
        row = one(r for r in reply['tasks'] if r['task'] == alias)
        need(row['request_ns'] == 800*MS)
        cut = trace.rows[alias][16]
        output[role] = (tag(row), row['reason'], cut['current'], cut['interval'])
    return output


def compare(totals, rows):
    counts = totals['outcomes']
    counts['paired'] += 1
    for gap, (label,reason,current,interval) in rows.items():
        counts[f'{gap}/{label}'] += 1
        counts[f'{gap}/reason/{reason}'] += 1
        counts[f'{gap}/current/{current}'] += 1
        counts[f'{gap}/interval/{interval}'] += 1
    for low, high in zip(GAPS,GAPS[1:]):
        x, y = rows[low], rows[high]
        key = f'{low}-{high}'
        totals[key][x[0]+'->'+y[0]] += 1
        for field,a,b in zip(('label','reason','current','interval'),x,y,strict=True):
            totals[key]['changed_'+field] += a!=b
    original = rows['original'][0]
    stable = len({v[0] for v in rows.values()})==1
    counts['stable'] += stable
    if not stable:
        counts['unstable_original_'+original] += 1


def score(data):
    import live96
    triples = {'ongoing':defaultdict(list), 'completed':defaultdict(list)}
    archive = Counter()
    effects = {k:defaultdict(Counter) for k in ('isolated','other_short')}
    with live96.frozen.threadpool_limits(limits=1):
        for triple, policy, ongoing, sig, sizes, packet, reply, keys in cases(data):
            base = replay(packet,keys,reply)
            need(base['A'][0]=='q0')
            archive['matched_tasks'] += 2
            name = 'ongoing' if ongoing else 'completed'
            b = one(t for t in packet['tasks'] if t['task']==keys['B'])['events']
            grid = tuple(tuple(e[k]//TICK for k in CLOCKS) for e in b)
            label,reason,_,_ = base['B']
            triples[name][triple].append(dict(sig=sig,sizes=sizes,label=label,reason=reason,
                    policy=policy, tick=packet['until_ns']//TICK,grid=grid))
            if not ongoing:
                continue
            archive['matched_active_payloads'] += 1
            archive[policy+'/'+label] += 1
            gaps = [b[i+1]['occurred_ns']-b[i]['occurred_ns'] for i in (0,1)]
            category = 'short' if min(gaps)<=20*MS else 'long'
            archive[category+'/'+reason] += 1
            archive[category+'/'+label] += 1
            need(ordered(b))
            variants = packets(packet,keys['B'])
            if variants is None:
                archive['ineligible/'+label] += 1
                continue
            rows = {'original':base['B']}
            for gap, variant in variants.items():
                answer = replay(variant,keys)
                need(answer['A']==base['A'])
                rows[gap] = answer['B']
            compare(effects['isolated' if gaps[1]>20*MS else 'other_short'], rows)
    need(archive['matched_tasks']==288 and archive['matched_active_payloads']==72)
    return dict(archive_sha256=ARCHIVE, pilot_sha256=PROGRAM, archive=archive,
                series={k:describe(v) for k,v in triples.items()}, timing=effects,
                accuracy=None, elapsed=None)


if __name__ == '__main__':
    need(len(sys.argv)==3 or len(sys.argv)==4 and sys.argv[3]=='--write')
    data = sealed(*sys.argv[1:3])
    raw = (json.dumps(score(data),indent=2,sort_keys=True)+'\n').encode()
    if len(sys.argv)==4:
        with OUT.open('xb') as f:
            f.write(raw)
    need(OUT.read_bytes().replace(b'\r\n',b'\n')==raw)
    print(sha(raw))
