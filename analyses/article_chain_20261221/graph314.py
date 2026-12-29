"""Archive label structure only, no estimation, fitting or decision rule."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs313 as p
from inputs313 import check, x
from ownership108 import ARCHIVES


def audit(root, part):
    counts, graph, methods = Counter(), Counter(), Counter()
    before, after, switches, switches_direct = (defaultdict(Counter) for _ in range(4))
    for r in p.rows(root, part):
        counts['sessions'] += 1
        times = [x.v.clock(t['time_s']) for t in r['truth']]
        phases = [t['state'] for t in r['truth'] if x.v.clock(t['time_s']) < r['stop']*x.UNIT]
        check(phases[0] == 0 and times == sorted(set(times)))
        agent = r['slots'].get('agent')
        # A known position requires one unambiguous association in 308.
        index, by_phase = {}, defaultdict(list)
        lines, evidence = [[], []], [[], []]
        for finish, slot, start, status, lost, linked in r['replies']:
            if linked:
                index[slot, start] = len(evidence[slot])
            evidence[slot].append(finish)
        for start, slot, method, end, status, _, q, k, *_ in r['calls']:
            check(k < len(phases) and q == (phases[k] if slot == agent else 0))
            check(q == (phases[bisect_right(times, start*x.UNIT)-1] if slot == agent else 0))
            line = lines[slot]
            where = index.pop((slot, start))
            check(evidence[slot][where] == end)
            methods[f'{q}/{"POST" if method else "GET"}'] += 1
            if line:
                prev, pos, label, old, done = line[-1]
                check(where > pos and done < start)
                if prev == 1 and method == 0:
                    name = str(label) if slot == agent else 'routine'
                    switches[name][q] += 1
                    if where == pos+1:
                        switches_direct[name][q] += 1
            if slot == agent:
                by_phase[k].append(len(line))
            line.append((method, where, q, k, end))
        check(not index)
        counts['ambiguous'] += r['missing']
        for k, q in enumerate(phases):
            successor = phases[k+1] if k+1 < len(phases) else 'end'
            graph[f'{q}/{successor}'] += 1
            if q not in (2, 3, 4, 5):
                continue
            check(agent is not None)
            line = lines[agent]
            if q in (3, 5):
                b = before[q]
                b['intervals'] += 1
                b['expected_predecessor'] += phases[k-1] == q-1
                if not by_phase[k]:
                    b['no_get'] += 1
                    continue
                i = by_phase[k][0]
                method, pos, *_ = line[i]
                check(method == 0)
                if i and line[i-1][3] == k-1 and line[i-1][0] == 1:
                    b['preceding_post'] += 1
                    b['no_intervening_reply'] += pos == line[i-1][1]+1
                else:
                    b['missing_post'] += 1
            else:
                b = after[q]
                b['intervals'] += 1
                if not by_phase[k]:
                    b['no_post'] += 1
                    continue
                i = by_phase[k][-1]
                check(line[i][0] == 1)
                if i+1 == len(line):
                    b['no_followup'] += 1
                    continue
                method, pos, label, h, done = line[i+1]
                b[f'next_{"POST" if method else "GET"}_{label}'] += 1
                b['skipped_interval'] += h != k+1
    expected = {'r04': 72, 'test': 36, 'r06': 216}
    check(counts['sessions'] == expected[part])
    for q in (2, 4):
        check(after[q]['intervals'] == sum(v for k, v in graph.items() if k.startswith(f'{q}/')))
        check(before[q+1]['expected_predecessor'] == graph[f'{q}/{q+1}'])
    return dict(counts=counts, transitions=graph, calls=methods,
                first_get=before, last_post=after, post_get=switches,
                post_get_without_gap=switches_direct)


if __name__ == '__main__':
    result = {part: audit(Path(sys.argv[1]), part) for part in ('r04','test','r06')}
    result['pins'] = {f.name: x.sha(f) for f in (Path(__file__), HERE/'inputs313.py',
                      HERE/'inputs308.py', HERE/'inputs307.py', HERE/'ownership108.py')}
    result['archives'] = {**{k:x.x.p.clock132.SCHEDULES[k][1] for k in ('r04','r06')},
                          'test':ARCHIVES['r05'][1]}
    x.save(HERE/'graph314.json', result)
