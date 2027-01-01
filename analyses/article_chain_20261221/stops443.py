"""Audit transition windows, never use an episode label as a delivered observation."""
from bisect import bisect_left
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture402 as c
from capture402 import require


def inside(stamps, start, stop):
    return bisect_left(stamps, start) < bisect_left(stamps, stop)


def audit():
    samples = Counter()
    by_state, by_archive = defaultdict(Counter), defaultdict(Counter)
    matches = defaultdict(lambda: (Counter(), Counter()))
    totals, late, reasons, before = Counter(), Counter(), Counter(), Counter()
    offsets = []
    for name, _, row, _ in c.inputs(False):
        direct = c.ref.direct(row)
        links = c.ref.compatibility(direct, row['clients'])
        calls = sorted((e['received_s'], links[i][0], c.operation(e), e)
                       for i, e in direct.items())
        times = [x[0] for x in calls]
        require(all(a < b for a, b in zip(times, times[1:])))
        returns = {actor: sorted(x['time_s'] for x in row['clients'] if x['actor'] == actor)
                   for actor in c.ref.ACTORS}
        changes = sorted(x['received_s'] for x in row['mutations'])
        observations = sorted(x['received_s'] for x in row['events'])
        episodes = row.get('episodes', [])
        starts = [ep['started_s'] for ep in episodes]
        ends = [ep['ended_s'] for ep in episodes]
        require(all(a <= b for a, b in zip(ends, starts[1:])))
        truth = row['truth']
        end = row['observation_end_s']
        samples['records'] += 1
        samples['direct'] += bisect_left(times, end)
        for i, entry in enumerate(truth[1:], 1):
            t, q = entry['time_s'], entry['state']
            if t >= end:
                continue
            stop = min(end, truth[i+1]['time_s']) if i+1 < len(truth) else end
            cut = min(stop, t+.25)
            require(t < cut and truth[i-1]['state'] != q)
            a, b = bisect_left(times, t), bisect_left(times, cut)
            window = calls[a:b]
            actors = {call[1] for call in window}
            full = cut == t+.25
            first = window[0][1] if window else 'none'
            fields = dict(n=1, full=full, direct=len(window),
                          any_direct=bool(window), full_without_direct=full and not window,
                          no_service_event=not inside(observations, t, cut),
                          mutation=inside(changes, t, cut),
                          only_legit=actors == {'legit'})
            for actor in c.ref.ACTORS:
                fields['any_'+actor] = actor in actors
                fields['full_with_'+actor] = full and actor in actors
                fields['return_'+actor] = inside(returns[actor], t, cut)
            for actor in (*c.ref.ACTORS, 'ambiguous', 'none'):
                fields['first_'+actor] = first == actor
            by_state['q'+str(q)].update(fields)
            if window:
                _, who, op, e = window[0]
                signature = e['method'], e['target'], e['path']
                keys = dict(op_line=(op, who), route_line=(*signature, who),
                            route_line_status=(*signature, who, e['status']),
                            archive_route_line=(name, *signature, who),
                            archive_route_line_status=(name, *signature, who, e['status']))
                for label, key in keys.items():
                    matches[label][int(q != 0)][key] += 1
            if q != 0:
                continue
            reasons[entry['reason']] += 1
            before['q'+str(truth[i-1]['state'])] += 1
            j = bisect_left(ends, t)
            if j < len(ends) and ends[j] < cut:
                require(starts[j] <= t and not episodes[j]['right_censored'])
                offsets.append(round((ends[j]-t)*1e9))
                fields['episode_end'] = 1
            k = bisect_left(starts, t)
            restart = starts[k] if k < len(starts) else float('inf')
            fields['restart_in_window'] = restart < cut
            fields['restart_in_phase'] = restart < stop
            # This is the first *unambiguously attributed* later call.
            later = next((x for x in calls[b:bisect_left(times, stop)] if x[1] == 'agent'), None)
            fields['later_agent'] = later is not None
            if later:
                late[later[2]] += 1
                require(restart <= later[0] <= ends[k])
            by_archive[name].update(fields)
            totals.update(fields)

    pairs = {}
    for label, (stopped, active) in matches.items():
        pairs[label] = dict(stops_with_match=sum(stopped[k] for k in active),
                            active_with_match=sum(active[k] for k in stopped),
                            disjoint=sum((stopped & active).values()))
    counts = [by_state['q'+str(i)]['n'] for i in range(6)]
    require(samples == dict(records=276, direct=204786))
    require(counts == [809, 1049, 628, 358, 191, 81])
    require(sum(by_archive[n]['n'] for n in by_archive) == counts[0])
    require(reasons == {'agent_stopped': 809} and late == {'G': 739})
    require(totals['any_agent'] == totals['return_agent'] == totals['restart_in_window'] == 0)
    require(totals['only_legit'] == totals['any_direct'] == 807)
    require(len(offsets) == 790)
    allowed = sum(n//20 for n in counts[1:])
    paired = pairs['archive_route_line']['disjoint']
    bound = totals['any_direct'] - paired + min(allowed, paired)
    return dict(samples=samples, by_state=by_state, stops_by_archive=by_archive, stops=totals,
                causes=reasons, prior=before, later_first=late, matches=pairs,
                episode_end_offset_ns=[min(offsets), max(offsets)],
                limit=dict(allowed_active_exclusions=allowed, stop_ceiling=bound,
                           stop_required=(4*counts[0]+4)//5))


if __name__ == '__main__':
    require(sys.argv[1:] in (['--verify'], ['--calculate']))
    doc = audit()
    path = HERE/'stops443.json'
    if sys.argv[1:] == ['--verify']:
        require(json.loads(path.read_bytes()) == doc)
    else:
        with path.open('x', encoding='utf8', newline='\n') as f:
            json.dump(doc, f, sort_keys=True, indent=2)
            f.write('\n')
    print(doc['stops'], doc['limit'])
