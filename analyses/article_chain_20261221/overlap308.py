"""Post hoc cost of abstention on exact matches in the clean dispatcher sample.

The control has been examined. This cannot estimate out-of-sample risk.
Uses locked reply codes and original elapsed times, with zero extra latency.
"""
from collections import Counter
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bound308 as b
import capture308 as c
import inputs308 as x


def read(name):
    return json.loads((x.HERE/name).read_bytes())


def analyse(root):
    name = 'routine308b.json'
    bound = read('bound308.json')
    pins = read('pins308.json')
    trace = c.path('r06', 'clean')
    for f in [*(x.HERE/n for n in c.FILES), trace]:
        x.check(pins[f.name] == x.sha(f))
    x.check(x.sha(x.HERE/name) == bound['files'][name])
    shared = b.tables(b.local(name), True)['actual']
    x.check(len(shared) == 6 and set(shared.values()) == {16})
    buf = trace.read_bytes()
    outputs = c.FMT.iter_unpack(zlib.decompress(buf[32:]))
    digest = c.sha256()
    by_age = {}
    groups = {k: Counter(n=0, ok=0, wrong=0, unknown=0)
              for k in ('empty', 'shared', 'other_single', 'multiple')}
    intervals = 0
    for row in x.corpus(root, 'r06'):
        lanes = [x.Dispatch(), x.Dispatch()]
        end = 0
        stamps = [x.v.clock(t['time_s']) for t in row['truth']]
        stop = row['stop']*x.UNIT
        wanted = {i for i,t in enumerate(row['truth'])
                  if i and stamps[i] < stop and t['state'] == 1}
        intervals += len(wanted)
        for event,j in x.queries(row, 'clean'):
            digest.update(c.WIRE.pack(*event))
            duration,code,_,conf,_ = next(outputs)
            end = max(event[0], end) + duration
            if event[2] == 0:
                continue  # the next invocation evicts stale records too
            values = x.step(lanes, event)
            if j is None:
                continue
            t,slot,m,_,_,_,q,idx,http,_ = row['calls'][j]
            if q != 1 or idx not in wanted:
                continue
            wanted.remove(idx)
            x.check(slot == row['slots']['agent'] and m == 0)
            limit = min(stamps[idx]+x.DUE*x.UNIT, http*x.UNIT, stop,
                        stamps[idx+1] if idx+1 < len(stamps) else stop)
            x.check(stamps[idx] < t*x.UNIT < end*x.UNIT < limit)
            x.check((code == 6) == (conf < 8564))
            if values is None:
                key = 'empty'
            elif tuple(values) in shared:
                key = 'shared'
                age = str(values[0])
                record = by_age.setdefault(age, dict(q1=0, q0=shared[tuple(values)],
                                                     code=code, confidence=conf))
                x.check((record['code'],record['confidence']) == (code,conf))
                record['q1'] += 1
            else:
                key = 'other_single' if values[4] == 1 else 'multiple'
            group = groups[key]
            group['n'] += 1
            group['ok' if code == q else 'unknown' if code == 6 else 'wrong'] += 1
        x.check(not wanted)
    x.check(next(outputs, None) is None and digest.digest() == buf[:32])
    x.check(intervals == 879)
    locked = read('r06_clean308.json')['onset']['open/call/all/1']
    total = sum(groups.values(), Counter())
    x.check((total['n'],total['ok'],total['wrong']) ==
            (locked['n'],locked['first'],locked['first_wrong']))
    expected = bound['bounds'][name]['actual']
    x.check(sorted((int(k),v['q1'],v['q0']) for k,v in by_age.items()) ==
            sorted(map(tuple,expected['items'])))
    x.check(all(v['code'] in (1,6) for v in by_age.values()))
    false = sum(v['q0'] for v in by_age.values() if v['code']==1)
    x.check(false == read('local308.json')['lookup_b']['q1']['GET'])
    return dict(by_age=by_age, groups=groups, false_q1=false, first=total,
                without_shared=total['ok']-groups['shared']['ok'],
                multiple_only=groups['multiple']['ok'],
                minimum=(intervals*4+4)//5, trace=pins[trace.name])


if __name__ == '__main__':
    results = analyse(Path(sys.argv[1]))
    x.save(x.HERE/'overlap308.json', results)
    print(results)
