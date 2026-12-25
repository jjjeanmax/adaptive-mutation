"""Passive diagnostics on pre-decision inputs only. No actuation or timing claims."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import sys

import pilot132
import prefix150
from prefix154 import Trace
from trial157 import LABELS, TRIAL, audit, need, one, read_path, sha


HERE = Path(__file__).resolve().parent
LIMIT = 800_000_000
MODES = ('original', 'reverse', 'rename', 'uniform_size', 'tail3', 'tail2',
         'swap_tail2', 'clone_tail2')


def cases(data):
    for run in json.loads(data['runs.json'])['runs']:
        folder = run['run'] + '/'

        def journal(path):
            src = one(v for k, v in data.items() if k.startswith(folder + path)
                      and k.endswith('.jsonl'))
            return [json.loads(line) for line in src.splitlines()]

        coord = journal('journals/coordinator')
        ctl = journal('loop/controller-')
        for est in ctl:
            if est['event'] != 'estimate':
                continue
            block = est['block']
            declaration = [d for d in coord if d.get('block') == block]
            active = one(d for d in declaration if d['event'] == 'declare_block')['b_state']
            roles = {a: LABELS[one(d for d in declaration
                                    if d['event'] == 'declare' and d['key'] == key)['side']]
                     for a, key in est['aliases'].items()}
            need(set(roles.values()) == {'A', 'B'})
            yield est['input'], est['reply'], roles, active == 'running'


def variant(msg, mode):
    """Apply identical transforms to both inputs before learning either role."""
    need(mode in MODES)
    pkt = deepcopy(msg)
    items = pkt['tasks']
    keys = [t['task'] for t in items]
    if mode == 'reverse':
        items.reverse()
    if mode == 'rename':
        pkt['session'] = 'otheralias001'
        for i, t in enumerate(items):
            t['task'] = f'otherkey{i:06d}'
        need(set(keys).isdisjoint(t['task'] for t in items))
    for t in items:
        if mode == 'uniform_size':
            for e in t['events']:
                e['bytes'] = 598
        if mode in ('tail2', 'swap_tail2', 'clone_tail2', 'tail3'):
            length = 3 if mode == 'tail3' else 2
            t['events'] = [e for e in t['events'] if e['received_ns'] < LIMIT][-length:]
    a, b = items
    if mode == 'swap_tail2':
        a['events'], b['events'] = b['events'], a['events']
    if mode == 'clone_tail2':
        b['events'] = deepcopy(a['events'])
    original = dict(zip([t['task'] for t in items], keys, strict=True)) if mode == 'rename' else {
        k: k for k in keys}
    return pkt, original


def answers(msg, mode, stored=None):
    import live96
    packet, original = variant(msg, mode)
    engine = Trace(live96.Stream())
    reply = pilot132.estimate(engine, packet)
    if stored is not None:
        need(stored == reply)
    result = {}
    for row in reply['tasks']:
        task = row['task']
        first = engine.rows[task][16]
        result[original[task]] = (row['label'], row['reason'], tuple(row['possible']),
                                  row['request_ns'], first['current'], first['interval'])
    need(set(result) == set(original.values()) and len(result) == 2)
    return result


def signatures(pairs, width_ms):
    def signature(rows):
        step = width_ms * 1_000_000
        return tuple((e['occurred_ns']//step, e['received_ns']//step, e['bytes'])
                     for e in rows[-2:])
    keys = [(signature(a), signature(b)) for a, b in pairs]
    a, b = (Counter(k[i] for k in keys) for i in (0, 1))
    return dict(within=sum(left == right for left, right in keys),
                mixed_pairs=sum((a & b).values()), correct_bound=sum((a | b).values()))


def run(root, frozen):
    prefix150.verify(frozen)
    stem = Path(root) / 'stage2_trial_20261225'
    data = read_path(str(stem) + '_evidence.zip')
    verified = audit(data, Path(str(stem) + '_SHA256SUMS.json').read_bytes())
    need(verified == json.loads((HERE/'trial157.json').read_bytes()))
    import live96
    counts, matches, pairs, order = Counter(), Counter(), [], Counter()
    seen = 0
    with live96.frozen.threadpool_limits(limits=1):
        for msg, saved, roles, active in cases(data):
            base = answers(msg, 'original', saved)
            seen += 1
            if not active:
                continue
            seq = {roles[t['task']]: t['events'] for t in msg['tasks']}
            for k, events in seq.items():
                sizes = (598, 598) if k == 'A' else (295, 295, 295, 598, 598)
                need(tuple(e['bytes'] for e in events) == sizes)
                need(all(e['received_ns'] < LIMIT for e in events))
            a, b = seq['A'], seq['B']
            pairs.append((a, b))
            order['A_first'] += next(iter(seq)) == 'A'
            for i in (1, 2):
                order[f'B_later_last_{i}'] += b[-i]['received_ns'] > a[-i]['received_ns']
            for mode in MODES:
                outputs = base if mode == 'original' else answers(msg, mode)
                matches[mode] += outputs == base
                if mode in ('reverse', 'rename', 'uniform_size'):
                    need(outputs == base)
                if mode == 'tail2':
                    cleaned = outputs
                if mode == 'swap_tail2':
                    need(list(outputs.values()) == list(cleaned.values())[::-1])
                if mode == 'clone_tail2':
                    need(len(set(outputs.values())) == 1)
                for key, row in outputs.items():
                    label, reason, _, request, current, interval = row
                    need(request == LIMIT)
                    field = f'{mode}/{roles[key]}'
                    counts[f'{field}/{label or "unknown"}/{reason}'] += 1
                    counts[f'{field}/codes/{current}/{interval}'] += 1
    need(seen == 144 and len(pairs) == 72)
    return dict(source=TRIAL, reproduced=seen, pairs=len(pairs), order=order,
                same_both=matches, replies=counts,
                tail_bounds={str(w): signatures(pairs, w) for w in (10, 25, 50, 100, 200)})


if __name__ == '__main__':
    text = json.dumps(run(*sys.argv[1:3]), indent=2, sort_keys=True)+'\n'
    filename = HERE/'pairs166.json'
    if sys.argv[3:] == ['--write']:
        with filename.open('x', encoding='utf-8', newline='\n') as f:
            f.write(text)
    else:
        need(len(sys.argv)==3 and text == filename.read_text('utf-8'))
    print('matched', sha(text.encode()))
