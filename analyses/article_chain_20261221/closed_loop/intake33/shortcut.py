"""Retrospective leakage diagnostic. No production estimates or timing credit."""
from collections import Counter, defaultdict
from hashlib import sha256
import json

from audit import AGE, BASE, INDEX, PHASES, archive, check, check_product


def prefix(log):
    """Select service use and dispatcher bit from this slice. No issued responses."""
    f, tick = log['info'], log['tick']
    check(f['begin'] < f['cut'] < tick, 'slice')
    check(len(set(f['tasks'])) == len(f['rows']) == 2, 'task count')
    result = {}
    for task, r in zip(f['tasks'], f['rows']):
        check(task == r['task'] and f['begin'] < r['sent'] < r['started'] <= r['start']
              < f['cut'] < r['verified'] < tick, 'task prefix')
        if r['anchors']:
            marker, = r['anchors']
            check(not r['orders'] and marker['root'] == r['root']
                  and r['started'] <= marker['confirmed_ns'] < r['start'], 'marker')
        else:
            order, = r['orders']
            check(order['root'] == r['root'] and order['approved_ns'] <= r['sent'], 'order')
        # For content, use the stored product visible in the service prefix.
        # check_product verifies the local intermediate read, not the final write.
        j = {'items': 1, 'access': 2, 'content': 5 if r.get('saved') else 3,
             'channel': 4}[r['field']]
        check_product(r, j, f['cut'])
        result[task] = (j, bool(r['anchors']))
    return result


def guess(before, current):
    """Exactly two features per operation. Return None if the shortcut does not fire."""
    first, a = before
    second, b = current
    return PHASES[second] if first != second and a == b else None


def predictions(logs):
    old, new = logs
    a, b = old['info'], new['info']
    check((a['v'], b['v']) == (1, 2) and old['tick'] < b['begin']
          and (a['sid'], a['epoch']) == (b['sid'], b['epoch']), 'sequence')
    previous, current = prefix(old), prefix(new)
    check(previous.keys() == current.keys(), 'task mismatch')
    return {task: (previous[task], now, guess(previous[task], now))
            for task, now in current.items()}


def sealed(node):
    """Read only the observation trace and index before evaluating the diagnostic."""
    folder = BASE/node
    data = (folder/'index.json').read_bytes()
    check(sha256(data).hexdigest() == INDEX[node][1], 'index')
    issued = (folder/'issued.jsonl').read_bytes()
    check(sha256(issued).hexdigest() == json.loads(data)['issued.jsonl'], 'issued')
    return [predictions(json.loads(line)) for line in issued.splitlines()]


def analyze(node):
    forecasts = sealed(node)
    pairs, *_ = archive(BASE/node)
    roles = Counter()
    both = Counter()
    per_phase = Counter()
    groups = defaultdict(Counter)
    flags = Counter()
    by_mode = Counter()
    late = Counter()
    for forecast, (spec, logs, ref, receipts) in zip(forecasts, pairs, strict=True):
        for i, task in enumerate(logs[1]['info']['tasks']):
            before, current, predicted = forecast[task]
            x, y = before[0], current[0]
            labels = []
            for v, j in enumerate((x, y)):
                job = ref['jobs'][v][i]
                check(job['service'] == ('', 'index', 'membership', 'match', 'relationship', 'copy')[j]
                      and job['channel_seen'] == job['mode'] in ('routine', 'case'), 'channel')
                role = j if job['channel_seen'] == 'case' else 0
                check(role == spec[i][v], 'role')
                labels.append(role)
                frame = logs[v]['info']
                ack = receipts[v][i]
                check(frame['rows'][i]['tx'] == ack['tx'] and frame['rows'][i]['task'] == task, 'receipt')
                for k, item in [('tick', logs[v]), ('issued', logs[v]),
                                ('applied', ack), ('written', ack)]:
                    if item[k] >= frame['begin'] + AGE:
                        late[v+1, k, predicted is not None] += 1
            q = PHASES[labels[1]]
            roles[q] += 1
            both[bool(labels[0]), bool(labels[1]), x == y] += 1
            groups[x, y][q] += 1
            for name, result in [('observed', predicted),
                                 ('flip_second', guess(before, (y, not current[1])))]:
                if result is not None:
                    flags[name, result == q] += 1
            if predicted is not None:
                per_phase[q] += 1
                by_mode[tuple(spec[2:])] += 1
    return dict(n=sum(roles.values()), roles=roles, singles=per_phase, both=both,
                cells=len(groups), mixed=sum(len(g) > 1 for g in groups.values()),
                upper=sum(max(g.values()) for g in groups.values()),
                flags=flags, by_mode=by_mode, late=late)


if __name__ == '__main__':
    for node in INDEX:
        print(node)
        for k, value in analyze(node).items():
            print(k, value)
