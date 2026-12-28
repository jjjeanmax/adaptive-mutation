"""Post hoc overlap check, with explicit use of retrospective task attribution.

Count support, never emit task identifiers, reference paths or forecasts.
"""
from collections import Counter, defaultdict
from itertools import groupby
from pathlib import Path
import json
import sys

import prefix247a as prior
import capture279b as capture
from capture279b import a, check, HERE, verify_or_write
from phase_request_handler_history import CATALOG, DESCRIBE, OPEN, COUNT, handler, signature
from phase_request_two_lines import GAP, DEPTH, METHOD

DEST = HERE/'overlap279.json'
EMPTY = (True, ())
LOCK = '7a976a40bf7605d9133eeb50c47419c1d7af8f356b10d49b9718a1dfda30c1dc'


def project(line, t, now):
    if line is None or now[0] != 'GET':
        return {}
    full, history = line
    if history:
        check(history[-1][0] < t)
    out = {}
    raw = [(q,status) for _,q,status in history]
    h = prior.post(raw)
    if h:
        out['opening'] = prior.key(h,now)
    if history and history[-1][2] == 200:
        _, previous, _ = history[-1]
        if (previous[0] == 'GET' and previous[2] == now[2]
                and {previous[1], now[1]} == {DESCRIBE, CATALOG}):
            out['pair'] = previous[1],now[1]
    if full:
        selected, time = [], t
        for stamp,(verb,kind,site,_),code in reversed(history):
            if time-stamp > GAP or len(selected) == DEPTH:
                break
            check(time > stamp)
            selected.append((METHOD[verb], 1 if 200 <= code < 300 else 2, COUNT*site+kind))
            time = stamp
        out['features'] = signature(tuple(reversed(selected)),now[0],now[2],now[1])
    return out


def early(record):
    # Same strict order as 247A. Match a past observation only when its
    # closing record is available on an unambiguous single request.
    past = [EMPTY, EMPTY]
    pending, rows = [], {}
    overlap = False
    for at, idx, data, status in prior.cap.p.timed(record):
        if idx is not None:
            method, site, kind = data
            q = (method, kind, site, None)
            rows[idx] = tuple(past), at, q
            pending.append((at,q,status))
            if len(pending)>1:
                overlap = True
                past = [(False,()),(False,())]
        else:
            matched = next((v for v in pending if v[-1] == status), None)
            check(matched is not None)
            if not overlap and len(pending) == 1:
                full,h = past[data]
                past[data] = full,h+(matched,)
            else:
                past[data] = False,()
            pending.remove(matched)
            if not pending:
                overlap = False
    # The current line is selected only at the reference stage.
    labels = a.ARCH.p.targets(record)
    for idx, (before,at,q) in rows.items():
        who, label = labels[idx]
        if who is None:
            yield None, {}
        else:
            check(record['events'][idx]['received_s'] not in
                  {v['time_s'] for v in record['truth'][1:]})
            yield label if who else 0, project(before[who], at, q)


def recent(record):
    sites = {}
    active, rows = {}, []
    for t, batch in groupby(a.ARCH.m.incoming(record), lambda v:v[0]):
        queued = []
        lineage, n = {}, Counter()
        for _,(_,before,(service,path),method),(after,status) in batch:
            q = method,handler(method,path),sites.setdefault(service,len(sites)),None
            check((before != after) == (q[1] == OPEN and status == 200))
            rows.append(project(active.get(before),t,q))
            queued.append((before,after,q,status))
            first = lineage.pop(before,before)
            lineage[after] = first
            n[first] += 1
        for before,after,q,status in queued:
            full,h = active.pop(before,EMPTY)
            if after not in lineage or n[lineage[after]] != 1:
                active[after] = False,()
            else:
                active[after] = full,h+((t,q,status),)
    for v,ref in zip(rows,prior.s.reference(record),strict=True):
        yield (None if ref[5] else ref[3]),v


def control():
    check(a.c.digest(capture.DEST) == LOCK)
    d = json.loads(capture.DEST.read_bytes())
    check(d['pins'] == capture.pins())
    predictions = iter(capture.unpack(d['sensors'],7))
    output = []
    for number, run in enumerate(json.loads(capture.SENSORS.read_bytes())['runs']):
        history = ()
        for index,(method,site,kind,code,scored) in enumerate(run['events'],1):
            t = index*25_000_000
            q = (method,kind,site,None)
            if scored:
                mask = next(predictions)[5]
                if run['family'] == 'description':
                    output.append((number, not (mask & 1), project((True,history),t,q)))
            history += ((t,q,code),)
    check(next(predictions,None) is None)
    check(len(output) == 2160 and sum(x for _,x,_ in output) == 1456)
    return output

def tally(keys, records, reader):
    counts, matches = Counter(), defaultdict(Counter)
    for record in records:
        counts['runs'] += 1
        seen = set()
        for q, views in reader(record):
            counts['seen'] += 1
            if q is None:
                counts['edge_or_unknown'] += 1
                continue
            for name, value in views.items():
                counts[name] += 1
                if (name, value) in keys:
                    matches[name, value][f'q{q}'] += 1
                    if name == 'pair':
                        token = f'{value[0]}-{value[1]}/q{q}'
                        counts[token] += 1
                        if token not in seen:
                            counts[token+'/runs'] += 1
                            seen.add(token)
    groups = defaultdict(Counter)
    for k, weights in keys.items():
        labels = matches[k]
        incident = sum(n for q,n in labels.items() if q != 'q0')
        c = groups[k[0]]
        c.update(distinct=1, on_control=weights['all'], excluded=weights['excluded'],
                 any_match=weights['all']*bool(labels), exclusions_matched=weights['excluded']*bool(labels),
                 incident_matches=incident, routine_matches=labels['q0'],
                 also_incident=weights['all']*bool(incident),
                 excluded_also_incident=weights['excluded']*bool(incident))
        c.update(labels)
    return dict(observed=counts, overlap=groups)


def score(folder, root):
    keys = defaultdict(Counter)
    distinct = defaultdict(set)
    for number, excluded, views in control():
        if 'pair' in views:
            token = '%s-%s' % views['pair']
            distinct[token].add(number)
            if excluded:
                distinct[token+'/excluded'].add(number)
        for item in views.items():
            keys[item].update(all=1, excluded=int(excluded))
    archives = {name:tally(keys, a.source(folder,name), early) for name in ('r04','test','r06')}
    archives['r08b'] = tally(keys,a.ARCH.m.source(root),recent)
    return dict(archives=archives, source=LOCK, script=a.c.digest(Path(__file__)),
                tasks={k:len(v) for k,v in distinct.items()},
                plan=a.c.digest(HERE/'PLAN279C.md'), retrospective_binding=True,
                corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv) == 3 or sys.argv[3:] == ['--write'])
    data = score(Path(sys.argv[1]),Path(sys.argv[2]))
    print(verify_or_write(DEST, data, len(sys.argv)==4))
