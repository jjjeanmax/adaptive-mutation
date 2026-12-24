"""Offline role compatibility for the two pinned synthetic sources. No model inputs."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
import json
import sys
import tarfile


ARCHIVES = {
    'r05': ('article2_r05_20261031T203231Z.tar.gz',
            'bd095c4a9902eda6640983aefee5cfc4b9cadc57e87b62472d3b68c9ad4f99e2', 108),
    'r06': ('article2_final_20261101T182938Z.tar.gz',
            '3ba218890c4f5ceb80bdf5d1b90353511990495c1316da8e731ddf14bc5ec1c9', 216),
}
ACTORS = ('legit', 'agent')
STEP = 50_000_000
CUTS = tuple(k/20 for k in range(4,481))
FIELDS = {
    'http': 'source occurred_s received_s target path method status bytes latency_ms',
    'auth': 'source occurred_s received_s success',
    'flow': 'source occurred_s received_s bytes',
    'clients': 'time_s actor status latency_ms',
    'episodes': 'index started_s ended_s right_censored',
    'truth': 'time_s state reason',
}
FIELDS = {key: set(spec.split()) for key,spec in FIELDS.items()}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def runs(root, name):
    """Return original run dictionaries, preserving event indices. No archive extraction."""
    file, pin, size = ARCHIVES[name]
    rows = []
    with (Path(root)/file).open('rb') as src:
        check(sha256(src.read()).hexdigest() == pin, 'archive digest')
        src.seek(0)
        with tarfile.open(fileobj=src, mode='r:gz') as arc:
            for m in arc:
                if m.isfile() and '/runs/' in m.name and m.name.endswith('.json'):
                    rows.append(json.load(arc.extractfile(m)))
    check(len(rows) == len({row['run_id'] for row in rows}) == size, 'run population')
    return sorted(rows, key=lambda row:row['run_id'])


@dataclass(frozen=True)
class Read:
    run_id: str
    event: int                # zero-based index in the original unsanitized events array
    role: str                 # compatibility under the two synchronous callers assumption
    phase: int                # global reference at collection, not the intent of this read
    cut_ns: int
    known_by_cut: bool        # hypothetical, requires access to the client return stream
    signature: tuple          # retained in memory only
    returned_by_cut: bool


def direct(row):
    return {i:e for i,e in enumerate(row['events']) if e['source']=='http' and e['target']!='peer'}


def compatibility(events, clients):
    """Consider every assignment preserving responses, order and one pending per caller.

    A service record precedes its return. A caller cannot have another server
    record until its previous return. A prefix cannot use future returns.
    Reset only at a completely closed block, independent of all later records.
    """
    series = [(e['received_s'],i,None) for i,e in events.items()]
    series.extend((c['time_s'],None,c) for c in clients)
    series.sort(key=lambda t:t[0])
    check(all(a[0]<b[0] for a,b in zip(series,series[1:])), 'ambiguous clock order')
    # Each path holds the pending event per actor, and assigned actors in this block.
    options = [({}, {})]
    resolved, out = {}, {}
    for stamp, index, reply in series:
        if index is not None:
            options = [({**p,a:index},{**history,index:a})
                       for p,history in options for a in ACTORS if a not in p]
        else:
            actor = reply['actor']
            options = [({k:v for k,v in p.items() if k != actor},history)
                       for p,history in options if actor in p
                       and events[p[actor]]['status']==reply['status']]
        check(options, 'no consistent assignment')
        for i in options[0][1]:
            if i not in resolved and len({history[i] for _,history in options}) == 1:
                resolved[i] = stamp
        if not options[0][0]:
            for i in options[0][1]:
                roles = {history[i] for _,history in options}
                role = next(iter(roles)) if len(roles)==1 else 'ambiguous'
                out[i] = role, resolved.get(i)
            options = [({}, {})]
    check(out.keys()==events.keys(), 'unmatched replies')
    return out


def reads(row):
    """Direct GET 200 records before 24 s, sorted by original collection time."""
    events = direct(row)
    links = compatibility(events,row['clients'])
    returns = {actor:sorted(c['time_s'] for c in row['clients'] if c['actor']==actor)
               for actor in ACTORS}
    stamps = [r['time_s'] for r in row['truth']]
    check(stamps == sorted(set(stamps)), 'reference order')
    items = []
    for i,e in sorted(events.items(), key=lambda pair:pair[1]['received_s']):
        at = e['received_s']
        if at >= CUTS[-1] or e['method']!='GET' or e['status']!=200:
            continue
        pos = bisect_right(stamps,at)-1
        check(pos>=0, 'missing initial reference')
        phase = row['truth'][pos]['state']
        role, known = links[i]
        k = bisect_right(CUTS,at)
        returned = role in ACTORS and returns[role][bisect_right(returns[role],at)]<CUTS[k]
        items.append(Read(row['run_id'],i,role,phase,(k+4)*STEP,
                          known is not None and known < CUTS[k],
                          tuple(e[f] for f in ('target','path','method','status','bytes')),
                          returned))
    return items


def pairs(items, first=0, second=5):
    """Maximal disjoint matches within a run and signature, in input order."""
    groups = defaultdict(lambda:([],[]))
    for item in items:
        key = item.run_id,item.signature
        if item.role=='legit' and item.phase==first:
            groups[key][0].append(item)
        elif item.role=='agent' and item.phase==second:
            groups[key][1].append(item)
    return [pair for left,right in groups.values() for pair in zip(left,right)]


def audit(row):
    """Counts only. No stream IDs, roles of individual events, or resource values leave."""
    check(row['clock']=='common_monotonic_in_one_process' and row['observation_end_s']==24,
          'different reference clock')
    for group in ('clients','episodes','truth'):
        check(all(set(x)==FIELDS[group] for x in row[group]), 'unexpected schema '+group)
    for e in row['events']:
        check(set(e)==FIELDS[e['source']] and e['occurred_s']<=e['received_s'], 'event schema')
        if e['source']=='http':
            check(e['target'] in ('A','B','registry','peer'), 'unknown routing role')
    check(all(c['actor'] in ACTORS and c['status']!=0 for c in row['clients']), 'unknown client')
    service = Counter(e['status'] for e in direct(row).values())
    check(service==Counter(c['status'] for c in row['clients']), 'response counts')
    stamps = [r['time_s'] for r in row['truth']]
    items = reads(row)

    def unchanged(i):
        pos = bisect_left(stamps,i.cut_ns/1_000_000_000)-1
        at = row['events'][i.event]['received_s']
        return pos==bisect_right(stamps,at)-1

    counts = Counter(runs=1,truth_changes_and_initial=len(stamps),episodes=len(row['episodes']),
                     dual_caller_runs=int(len({c['actor'] for c in row['clients']})==2),
                     direct_http=len(row['clients']),successful_reads=len(items),
                     internal_http=sum(e.get('target')=='peer' for e in row['events']),
                     q5_runs=int(any(e['state']==5 for e in row['truth'])))
    for phase in (0,5):
        group = [i for i in items if i.phase==phase]
        prefix = f'q{phase}_'
        counts[prefix+'reads'] = len(group)
        for role in (*ACTORS,'ambiguous'):
            selected = [i for i in group if i.role==role]
            counts[prefix+role] = len(selected)
            if role in ACTORS:
                counts[prefix+role+'_by_cut'] = sum(i.known_by_cut for i in selected)
                counts[prefix+role+'_by_cut_and_returned'] = sum(
                    i.known_by_cut and i.returned_by_cut for i in selected)
                counts[prefix+role+'_registry'] = sum(i.signature[0]=='registry' for i in selected)
        counts[prefix+'changed_before_cut'] = sum(not unchanged(i) for i in group)
        matched = pairs(items,phase,5)
        key = prefix+'legit_vs_q5_agent_'
        counts[key+'pairs'] = len(matched)
        counts[key+'runs'] = int(bool(matched))
        counts[key+'both_returned_and_known_by_cut'] = sum(
            all(i.known_by_cut and i.returned_by_cut for i in pair) for pair in matched)
        counts[key+'same_intervals_at_cut'] = sum(all(unchanged(i) for i in pair) for pair in matched)
        counts[key+'same_intervals_returned_and_known'] = sum(
            all(unchanged(i) and i.known_by_cut and i.returned_by_cut for i in pair)
            for pair in matched)
        counts[key+'same_cut'] = sum(a.cut_ns==b.cut_ns for a,b in matched)
    counts['read_phase_changed_during_collection'] = sum(
        bisect_right(stamps,row['events'][i.event]['occurred_s']) !=
        bisect_right(stamps,row['events'][i.event]['received_s']) for i in items)
    return counts


def report(root):
    result = {}
    for name in ARCHIVES:
        groups = defaultdict(Counter)
        for row in runs(root,name):
            counts = audit(row)
            groups[row['split']].update(counts)
            groups['all'].update(counts)
        result[name] = dict(sha256=ARCHIVES[name][1],counts=dict(groups))
    return result


if __name__ == '__main__':
    print(json.dumps(report(Path(sys.argv[1])),sort_keys=True,indent=2))
