"""Retrospective transition audit of frozen 307 forecasts on r06. No refitting."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture307 as c
from inputs307 import HERE, BUFFER, DUE, UNIT, MODES, check, sha, save, records, streams, references, v
from score307 import lookup


def assess(rows, mode):
    path = c.path('r06', mode)
    check(sha(path) == json.loads((HERE/'pins307.json').read_bytes())[path.name])
    data = path.read_bytes()
    raw = c.FMT.iter_unpack(zlib.decompress(data[32:]))
    digest = sha256()
    phases = [Counter() for q in range(6)]
    stats = Counter()
    return_gaps = []
    invalid_agent = 0
    for i, (r, (groups, slots)) in enumerate(zip(rows, streams(rows, mode), strict=True)):
        end = 0
        at, trace = [], []
        for cut, http, clients in groups:
            digest.update(c.packet([i, cut, http, clients]))
            lag, *vs = next(raw)
            end = max(cut, end) + lag
            at.append(end)
            trace.append((cut, end, tuple(vs[:8]), tuple(vs[8:])))
        calls, labels, idx = references(r)
        starts = [v.clock(e['time_s']) for e in r['truth']]
        stop = v.clock(r['observation_end_s'])
        check(starts == sorted(set(starts)) and r['truth'][0]['state'] == 0)
        by_interval = defaultdict(list)
        unresolved = set()
        for k in labels:
            if k not in calls:
                unresolved.add(idx[k])
                continue
            actor, target, method, start = calls[k]
            stamp = start * UNIT
            received = v.clock(r['events'][k]['received_s'])
            valid = starts[idx[k]] < stamp < received
            stats['invalid_starts'] += int(not valid)
            if actor != 'agent':
                continue
            invalid_agent += int(not valid)
            check(target == r['truth'][idx[k]]['state'])
            if target == 0 and idx[k] > 0:
                check(r['truth'][idx[k]]['reason'] == 'agent_stopped')
                return_gaps.append(stamp - starts[idx[k]])
            _, _, values, _ = lookup(at, trace, start, BUFFER)
            slot = slots[actor]
            code = values[4 + 2 * slot + method] if valid else 6
            by_interval[idx[k]].append((stamp, code, valid, values[slot] if valid else 6))
        for j, t in enumerate(starts):
            if j == 0 or t >= stop:
                stats['initial' if j == 0 else 'outside'] += 1
                continue
            q = r['truth'][j]['state']
            check(0 <= q < 6 and q != r['truth'][j-1]['state'])
            high = min(stop, starts[j+1] if j+1 < len(starts) else stop, t + DUE * UNIT)
            check(high > t)
            rec = phases[q]
            rec['n'] += 1
            rec['unresolved_present'] += int(j in unresolved)
            rec['truncated_at_end'] += int(high == stop and high < t + DUE * UNIT)
            seq = sorted(by_interval[j], key=lambda x:x[0])
            rec['identified'] += int(bool(seq))
            eligible = [a for a in seq if a[2] and t < a[0] < high]
            rec['available'] += int(bool(eligible))
            first = seq[0] if seq and seq[0][2] and t < seq[0][0] < high else None
            rec['no_first'] += int(first is None)
            rec['tie_first'] += int(len(seq)>1 and seq[0][0] == seq[1][0])
            for name, pos in (('new', 1), ('base', 3)):
                rec[name+'_any'] += int(any(a[pos] == q for a in eligible))
                if first is not None:
                    code = first[pos]
                    rec[name+('_first' if code == q else '_unknown' if code == 6 else '_wrong')] += 1
    check(next(raw, None) is None and data[:32] == digest.digest())
    for rec in phases:
        check(rec['tie_first'] == 0)
        for name in ('new', 'base'):
            check(rec['n'] == rec['no_first'] + sum(rec[name+s] for s in ('_first','_unknown','_wrong')))
            check(rec[name+'_first'] <= rec[name+'_any'] <= rec['available'] <= rec['identified'] <= rec['n'])
    check(len(return_gaps) == phases[0]['identified'])
    print(mode, 'q0 gaps (ns)', len(return_gaps), min(return_gaps)//UNIT,
          max(return_gaps)//UNIT, 'invalid on scenario line', invalid_agent, flush=True)
    return dict(info=stats, phases=phases)


if __name__ == '__main__':
    rows = records(Path(sys.argv[1]), 'r06')
    results = {m:assess(rows, m) for m in MODES}
    for mode, data in results.items():
        print(mode, data['info'], [(r['n'],r['available'],r['base_first'],r['new_first'],r['new_any'])
                                  for r in data['phases']], flush=True)
    save(HERE/'onset307.json', results)
