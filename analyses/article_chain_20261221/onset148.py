"""Retrospective r08b timing opportunities, never delivered decisions.

Use the primary reference, with a second join on raw records and decimal
seconds. Request positions are internal to the audit. Export counts only.
"""
from collections import Counter, defaultdict
from decimal import Decimal
from pathlib import Path
import sys

import handover144 as edges
from score147 import p, ref, audit, s, FORECAST, read, save, digest, check, HERE


PINS = {'handover144':'10d8bb21cc5334397def334bb8801c29f4a60606c9e4dc4a583c177f70844bb8',
        'times146':s.PIN, 'forecast147':FORECAST}
MODES = ('clean', 'single', 'bursts')


def direct(run):
    """Rebuild opportunities without score138.reference or edges.segments.

    Walk the raw client returns rather than the HTTP record order. Compare
    the *sets of individual calls*, not merely the totals by phase.
    """
    def seconds(x):
        return Decimal(str(x))

    end = seconds(run['observation_end_s'])
    http = [e for e in run['events'] if e['source']=='http' and e['target']!='peer']
    registered = {e['request_id']:(i,seconds(e['received_s'])) for i,e in enumerate(http)}
    check(len(registered)==len(http)==len(run['clients']))
    rows = []
    for c in run['clients']:
        key = c['actual_response_binding']['request_id']
        check(key in registered)
        i, at = registered.pop(key)
        back = seconds(c['time_s'])
        check(at<=back and c['actor'] in ('legit','agent'))
        if c['actor']=='agent':
            rows.append((at,back,i))
    check(not registered)
    truth = [(seconds(t['time_s']),t['state']) for t in run['truth']]
    episodes = [(seconds(e['started_s']),seconds(e['ended_s'])) for e in run['episodes']]
    out = []
    for j,(start,q) in enumerate(truth):
        if j==0 or start>=end:
            continue
        stops = [b for a,b in episodes if a<=start<=b]
        check(len(stops)==1)
        stop = min(end,truth[j+1][0]) if j+1<len(truth) else end
        deadline = min(stop,start+Decimal('0.250'))
        eligible = sorted((at,i,back) for at,back,i in rows
                          if start<at<deadline and back<=stops[0])
        out.append((q,tuple(i for _,i,_ in eligible),
                    tuple(i for at,i,back in eligible if at<back)))
    return out


def opportunity(change, refs):
    """Use the archive's capped deadlines and integer clock."""
    latest = change.start + edges.WINDOW
    calls = tuple(i for i in change.calls if change.start<refs[i][0]<latest)
    room = tuple(i for i in calls if refs[i][0]<refs[i][1])
    return change.phase,calls,room


def record(c, calls, room):
    c['changes'] += 1
    c['calls'] += len(calls)
    c['calls_with_room'] += len(room)
    c['no_call'] += int(not calls)
    c['zero_room_only'] += int(bool(calls) and not room)
    c['first_with_room'] += int(bool(room) and room[0]==calls[0])
    c['later_only'] += int(bool(room) and room[0]!=calls[0])
    c['any_with_room'] += int(bool(room))


def hits(c, q, calls, room, masks):
    right = 1 << q
    c['right_250'] += int(any(masks[i]==right for i in calls))
    c['right_250_with_room'] += int(any(masks[i]==right for i in room))
    c['first_right'] += int(bool(calls) and masks[calls[0]]==right)
    c['first_excluded'] += int(bool(calls) and not masks[calls[0]] & right)


def calculate(root):
    audit.provenance(root)
    for name,pin in PINS.items():
        check(digest(HERE/(name+'.json'))==pin)
    prior = read('handover144')
    old, new = (read(name)['batches'] for name in ('times146','forecast147'))
    check(ref.LIMIT==prior['budget_ns']==250_000_000)
    counts = Counter()
    groups, results = defaultdict(Counter),defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        check(run['clock']=='common_monotonic_in_one_process')
        refs = ref.reference(run)
        counts['runs'] += 1
        counts['registrations'] += len(refs)
        changes = list(edges.segments(run,refs,counts))
        events = [opportunity(change,refs) for change in changes]
        check(events==direct(run))
        for q,calls,room in events:
            record(groups[f'q{q}'],calls,room)
        for mode in MODES:
            base = [x[0] for x in p.unpack(old[f'256/{mode}/{i}'][0])]
            extra = p.unpack(new[f'normal/{mode}/{i}'][0])
            check(mode!='clean' or base==extra)
            for name,masks in (('143C',base),('147',extra)):
                check(len(masks)==len(refs) and all(type(m) is int and 0<m<64 for m in masks))
                for q,calls,room in events:
                    hits(results[f'{name}/{mode}/q{q}'],q,calls,room,masks)
    check(dict(counts)==prior['counts'])
    check(set(groups)=={f'q{q}' for q in range(6)})
    groups['all'] = sum(groups.values(),Counter())
    for mode in MODES:
        for name in ('143C','147'):
            prefix = f'{name}/{mode}/'
            results[prefix+'all'] = sum((results[prefix+f'q{q}'] for q in range(6)),Counter())
            for key,cell in groups.items():
                c = results[prefix+key]
                check(c['right_250_with_room']<=min(c['right_250'],cell['any_with_room']))
                prev = prior['archive'][f'{mode}/{key}']
                check(cell['changes']==prev['changes'] and
                      cell['changes']-cell['no_call']==prev['observed_250']==prev['followup'])
                if name=='143C':
                    check(all(c[field]==prev[field] for field in
                              ('right_250','right_250_with_room','first_right','first_excluded')))
    return dict(pins=PINS,archive_sha256=p.m.PUBLIC_SHA,counts=counts,
                window_ns=ref.LIMIT,groups=groups,outcomes=results)


if __name__=='__main__':
    save('onset148',calculate(Path(sys.argv[1])),sys.argv[2:])
