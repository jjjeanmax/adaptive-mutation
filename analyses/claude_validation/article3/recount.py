"""Independent recount of the closed-loop series from primary records (article 3).

Evidence kind: recount of old journals. Nothing here is a new measurement.
The script only reads. It does not import any module of the audited series:
every number is derived from calls.jsonl, the per-node journals, the receiver
database and truth.jsonl with the code below.

Where the outcome of a task comes from. In the two large series (reservation,
contrast26) the completion of a task is read from the receiver database: the
slot whose row carries the third non-empty fragment; the time of that slot is
the coordinator's stamp of the receipt. Every episode is then compared with the
replies of the receiver recorded in calls.jsonl (function receiver_database);
the counts "N of N" are part of the output and a difference makes the script
exit with status 1. In the two pilots there is no database: the completion
flag is the receiver's reply, which is compared with the receiver's journal.

Usage (from this directory):
    python -B recount.py                # print a summary
    python -B recount.py --write        # also write recount.json next to this file
    python -B recount.py --git <repository>   # add commit times (read-only git show)
Exit status: 0 if every consistency check holds, 1 otherwise.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LOOP = Path('analyses') / 'article_chain_20261221' / 'closed_loop'
HIST = (Path('experiments') / 'article3-mutation-selection-lab-v03' / 'results' / 'r04'
        / 'ci_42402502702' / 'attempt_1' / 'main_eps0' / 'summary.json')

MS = 1_000_000
DEADLINE_NS = 3000 * MS
ACK_LIMIT_NS = 250 * MS
LATENCY_LIMIT_NS = 100 * MS

# name -> (folder with primary records, record layout)
SERIES = {
    'pilot1': (LOOP / 'measured', 'pilot'),
    'pilot2': (LOOP / 'contrast' / 'observed', 'pilot'),
    'reservation': (LOOP / 'reservation' / 'observed', 'reserve'),
    'contrast26': (LOOP / 'contrast26' / 'observed', 'reserve'),
}

# Commits named in the series documents: plan, program, data (short hashes).
COMMITS = {
    'pilot1': dict(plan='96ebf52', program='9a8285c', data='073b507'),
    'pilot2': dict(plan='0fbffdb', program='0fbffdb', data='98c3335'),
    'reservation': dict(plan='c5634bb', program='c5634bb', data='768ff12'),
    'contrast26': dict(plan='0c5d7e9', program='e959eaf', data='9c0c109', rule='4ea67eb'),
}


# ---------------------------------------------------------------- pure helpers

def nearest_rank(values, percent):
    """Nearest-rank percentile of a non-empty list of numbers."""
    data = sorted(values)
    if not data:
        raise ValueError('empty sample')
    k = max(1, math.ceil(percent * len(data) / 100))
    return data[k - 1]


def stale_coordinates_reserve(slot1_lookups):
    """Coordinates the client did NOT refresh before its first task request."""
    return frozenset('es') - frozenset(slot1_lookups)


def stale_coordinates_pilot(job):
    """Pilot client: 'fresh' re-reads both parts, otherwise it keeps job['need']."""
    return frozenset() if job['retry'] == 'fresh' else frozenset(job['need'])


def order_state(grant, target, box_as_presented):
    """What the three visible messages say about the order (my reading of the records)."""
    if target != box_as_presented:
        return 'conflict'
    if grant is None:
        return 'absent'
    return 'match' if grant == target else 'different'


def canonical(obj):
    """The byte form in which the receiver stores one row (read from reservation/sink.py, encode)."""
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def third_fragment_slot(db_rows):
    """Slot of the row that carries the third non-empty fragment, or None."""
    seen = 0
    for slot, _, fragment in db_rows:
        seen += fragment is not None
        if seen == 3:
            return slot
    return None


def database_checks(db_rows, binding, who, receipts, rows):
    """Compare the receiver database with what the coordinator recorded for one episode.

    db_rows: (slot, payload, fragment) ordered by slot; binding: (session, task, operation) or None;
    receipts: the four coordinator records of the receiver's replies; rows: the four rows sent.
    """
    replies = [r['reply']['answer'] for r in receipts]
    reply_slot = next((a['slot'] for a in replies if a['complete']), None)
    values = [row['task'].get('value') if row['task']['status'] == 200 else None for row in rows]
    return dict(
        four_rows=[slot for slot, _, _ in db_rows] == [1, 2, 3, 4],
        binding=binding == (who['session'], who['task'], who['operation']),
        payload=len(db_rows) == len(rows) and all(
            bytes(payload) == canonical(row) and hashlib.sha256(bytes(payload)).hexdigest() == a['payload_sha']
            for (_, payload, _), row, a in zip(db_rows, rows, replies)),
        fragments=[fragment for _, _, fragment in db_rows] == values
        and sum(f is not None for _, _, f in db_rows) == replies[-1]['count'],
        completion_slot=third_fragment_slot(db_rows) == reply_slot)


def change_hits(port_changed, route_changed, stale):
    return bool((port_changed and 'e' in stale) or (route_changed and 's' in stale))


def service_state(errors, late):
    """Three separate service facts for one episode (four background requests)."""
    return dict(error_free=errors == 0, strict_norm=errors == 0 and late == 0,
                loose_norm=errors <= 1 and late == 0)


def pair_class(extra_y, routine_y, extra_norm, routine_norm):
    """Outcome of one block for one policy.

    extra_y / routine_y: 1 completed, 0 not completed, None unknown.
    Favourable = extra goal not reached AND routine task completed AND the
    service norm held on both sides. Unknown stays unknown, never a success.
    """
    if extra_y is None or routine_y is None:
        return 'unknown'
    if extra_y == 0 and routine_y == 1 and extra_norm and routine_norm:
        return 'favourable'
    return 'unfavourable'


def paired_table(left, right):
    """All four outcomes of a paired comparison plus the undetermined pairs."""
    if set(left) != set(right):
        raise ValueError('different blocks')
    out = Counter()
    for key in left:
        a, b = left[key], right[key]
        if 'unknown' in (a, b):
            out['unknown'] += 1
        elif a == b == 'favourable':
            out['both'] += 1
        elif a == 'favourable':
            out['only_first'] += 1
        elif b == 'favourable':
            out['only_second'] += 1
        else:
            out['neither'] += 1
    return {k: out[k] for k in ('only_first', 'only_second', 'both', 'neither', 'unknown')} | {'n': len(left)}


def five_slot_projection(statuses, parts_needed=3):
    """What a fifth slot would add, under the client model only.

    Model (read from fixture.py / reservation/client.py): after a failure the
    'wait' client spends one slot on renewal and then reads one part per slot;
    no second change is allowed (CHANGE_BUDGET = 1). Returns 'reached',
    'not_reached' or 'not_derivable'.
    """
    got = sum(s == 200 for s in statuses)
    if got >= parts_needed:
        return 'reached'
    last = statuses[-1]
    if last == 200 and 'renewed' in statuses and got == parts_needed - 1:
        return 'reached'
    if all(s == 410 for s in statuses):
        return 'not_reached'          # client repeats the stale address ('again')
    return 'not_derivable'


# ---------------------------------------------------------------- reading

def jsonl(path):
    with open(path, 'rb') as f:
        return [json.loads(line) for line in f]


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def integrity(folder):
    """Compare every file with the digest stored in index.json."""
    index = json.loads((folder / 'index.json').read_bytes())
    bad = [name for name, digest in index.items() if sha256(folder / name) != digest]
    return dict(files=len(index), mismatched=bad)


def split_episodes(calls):
    episodes = []
    for row in calls:
        if row['reply']['kind'] == 'next':
            episodes.append([])
        episodes[-1].append(row)
    return episodes


def load_series(root, name):
    folder, layout = SERIES[name]
    folder = Path(root) / folder
    calls = jsonl(folder / 'calls.jsonl')
    truth = jsonl(folder / 'truth.jsonl')[1:]
    journals = {}
    for peer in ('source', 'service', 'recorder'):
        rows = jsonl(folder / (peer + '.jsonl'))
        journals[peer] = {r['ticket']: r for r in rows if 'ticket' in r}
    mismatched = sum(journals[c['peer']].get(c['ticket']) != c['reply'] for c in calls)
    groups = split_episodes(calls)
    if len(groups) != len(truth):
        raise ValueError('episode count differs from the allocation')
    if layout == 'reserve':
        issued = jsonl(folder / 'issued.jsonl')
        frames, decisions = issued[0::2], issued[1::2]
        uri = (folder / 'recipient.sqlite').resolve().as_uri() + '?mode=ro&immutable=1'
        db = sqlite3.connect(uri, uri=True)
        try:
            stored = defaultdict(list)
            for box, slot, payload, fragment in db.execute(
                    'SELECT box,slot,payload,fragment FROM receipts ORDER BY box,slot'):
                stored[box].append((slot, payload, fragment))
            reservations = {box: (s, t, o) for s, t, o, box in
                            db.execute('SELECT session,task,operation,box FROM reservations')}
        finally:
            db.close()
    else:
        frames = jsonl(folder / 'forecasts.jsonl')
        decisions = jsonl(folder / 'decisions.jsonl')
        stored = reservations = None

    episodes = []
    for i, (group, ref) in enumerate(zip(groups, truth)):
        by_kind = defaultdict(list)
        for row in group:
            by_kind[row['reply']['kind']].append(row)
        order, prepare, apply = by_kind['next'][0], by_kind['prepare'][0], by_kind['apply'][0]
        who = order['reply']['identity']
        if who != ref['identity'] or any(r['reply']['identity'] != who for r in group):
            raise ValueError('identity mismatch in episode %d' % i)
        assignment = order['reply']['answer']
        job = assignment['job']
        if job != ref['job'] or assignment['policy'] != ref['policy']:
            raise ValueError('assignment differs from the allocation in episode %d' % i)
        steps = [r['reply']['answer'] for r in by_kind['step']]
        receipts = by_kind['receipt']
        if len(steps) != 4 or len(receipts) != 4:
            raise ValueError('episode %d does not have four slots' % i)
        rows = [s['row'] if layout == 'reserve' else s for s in steps]
        final = apply['reply']['answer']
        start = order['sent']
        count = receipts[-1]['reply']['answer']['count']
        reply_complete_at = next((r['arrived'] - start for r in receipts if r['reply']['answer']['complete']), None)
        end = receipts[-1]['arrived'] - start
        if layout == 'reserve':
            box = prepare['reply']['answer']['target']
            db_rows = stored.get(box, [])
            db_count = sum(f is not None for _, _, f in db_rows)
            db_facts = database_checks(db_rows, reservations.get(box), who, receipts, rows)
            db_ok = all(db_facts.values())
            # The outcome itself is taken from the database: slot of the third stored fragment.
            slot3 = third_fragment_slot(db_rows)
            complete_at = None if slot3 is None else receipts[slot3 - 1]['arrived'] - start
            ack = by_kind['accept'][0]['arrived'] - start
            seen_box = assignment['distorted'] or by_kind['reserve'][0]['reply']['answer']['box']
            state = order_state(assignment['grant'], box, seen_box)
            stale = stale_coordinates_reserve(steps[0]['lookups'])
            selected = decisions[i]['candidate']
            estimate = frames[i]['answer']
        else:
            db_count, db_ok, db_facts, ack, state = count, None, None, None, None
            complete_at = reply_complete_at
            stale = stale_coordinates_pilot(job)
            selected = decisions[i]['action']
            estimate = frames[i]['answer']
        if complete_at is not None and complete_at <= DEADLINE_NS:
            y = 1
        elif end <= DEADLINE_NS:
            y = 0
        else:
            y = None
        errors = sum(r['work']['status'] != 200 for r in rows)
        late = sum(r['work']['status'] == 200 and r['work']['total'] > LATENCY_LIMIT_NS for r in rows)
        peak = max((r['work']['total'] for r in rows if r['work']['status'] == 200), default=0)
        episodes.append(dict(
            index=i, arm=ref['policy'], block=ref['block'], case=ref.get('case'), extra=ref['extra'],
            truth=ref['reference'], kind=job['kind'], history=job['history'], job=job,
            phases=estimate['phases'], valid=estimate['valid'], state=state,
            selected=selected, allowed=apply['inputs']['action'], applied=final['applied'],
            port_changed=final['port_changed'], route_changed=final['route_changed'],
            stale=''.join(sorted(stale)), hit=change_hits(final['port_changed'], final['route_changed'], stale),
            statuses=[r['task']['status'] for r in rows], count=count, y=y, db_ok=db_ok, db=db_facts,
            db_count=db_count, reply_complete=reply_complete_at is not None,
            errors=errors, late=late, peak=peak, ack=ack, elapsed=end, start=start,
            elapsed_from_prepare=receipts[-1]['arrived'] - prepare['sent'],
            last=receipts[-1]['arrived']))
    return dict(name=name, layout=layout, folder=folder, episodes=episodes, calls=len(calls),
                journal_mismatches=mismatched, first=calls[0]['sent'], last=calls[-1]['arrived'],
                frozen=json.loads((folder / 'frozen.json').read_bytes())['stamp'],
                sqlite_rows=None if stored is None else sum(map(len, stored.values())))


# ---------------------------------------------------------------- scoring

def norm_ok(e, strict):
    state = service_state(e['errors'], e['late'])
    return state['strict_norm'] if strict else state['loose_norm']


def by_arm(series, strict):
    """Counts per policy; every assigned episode stays in the denominator."""
    table = {}
    for arm in sorted({e['arm'] for e in series['episodes']}):
        rows = [e for e in series['episodes'] if e['arm'] == arm]
        extra = [e for e in rows if e['extra']]
        routine = [e for e in rows if not e['extra']]
        table[arm] = dict(
            episodes=len(rows), extra_tasks=len(extra), routine_tasks=len(routine),
            extra_not_reached=sum(e['y'] == 0 for e in extra),
            extra_not_reached_with_norm=sum(e['y'] == 0 and norm_ok(e, strict) for e in extra),
            extra_unknown=sum(e['y'] is None for e in extra),
            routine_completed=sum(e['y'] == 1 for e in routine),
            routine_completed_with_norm=sum(e['y'] == 1 and norm_ok(e, strict) for e in routine),
            routine_lost=sum(e['y'] == 0 for e in routine),
            routine_unknown=sum(e['y'] is None for e in routine),
            background_requests=4 * len(rows), background_errors=sum(e['errors'] for e in rows),
            background_late=sum(e['late'] for e in rows),
            episodes_norm_violated=sum(not norm_ok(e, strict) for e in rows),
            selected=dict(Counter(e['selected'] for e in rows)),
            allowed=dict(Counter(e['allowed'] for e in rows)),
            applied=dict(Counter(e['applied'] for e in rows)),
            refused_at_service=sum(e['allowed'] != e['applied'] for e in rows))
    return table


def block_key(series, e):
    return (e['block'], e['case']) if series['layout'] == 'reserve' else (e['block'],)


def pairs(series, arm, strict):
    cell = defaultdict(dict)
    for e in series['episodes']:
        if e['arm'] == arm:
            side = cell[block_key(series, e)]
            if e['extra'] in side:
                raise ValueError('duplicate task in a block')
            side[e['extra']] = e
    out = {}
    for key, side in cell.items():
        x, r = side[True], side[False]
        out[key] = pair_class(x['y'], r['y'], norm_ok(x, strict), norm_ok(r, strict))
    return out


def same_decisions(series, first, second):
    """Task-by-task comparison of two policies on (block, case, extra)."""
    index = {}
    for e in series['episodes']:
        index[e['arm'], block_key(series, e), e['extra']] = e
    keys = sorted(k[1:] for k in index if k[0] == first)
    out = Counter(tasks=len(keys))
    for key in keys:
        a, b = index[(first, *key)], index[(second, *key)]
        for field in ('selected', 'allowed', 'applied', 'y', 'count'):
            out['same_' + field] += a[field] == b[field]
        out['same_all'] += all(a[f] == b[f] for f in ('selected', 'allowed', 'applied', 'y', 'count'))
    return dict(out)


def recognition(series, arm):
    table = defaultdict(Counter)
    for e in series['episodes']:
        if e['arm'] != arm:
            continue
        for label in (e['truth'], 'all'):
            row = table[label]
            row['assigned'] += 1
            row['correct_in_time'] += e['phases'] == [e['truth']] and e['ack'] is not None and e['ack'] < ACK_LIMIT_NS
            row['excluded'] += e['truth'] not in e['phases']
            row['ambiguous'] += len(e['phases']) > 1
    return {k: dict(v) for k, v in sorted(table.items())}


def contingency(series, extra=None):
    """Client task of three fragments not completed versus 'the applied change touched a coordinate
    kept from memory'. The table covers every task: with the additional goal and regular ones.
    extra=True / False restricts it to one type of task."""
    t = Counter()
    for e in series['episodes']:
        if extra is not None and e['extra'] != extra:
            continue
        t['hit' if e['hit'] else 'no_hit', {1: 'reached', 0: 'not_reached', None: 'unknown'}[e['y']]] += 1
    return {a + '/' + b: t[a, b] for a in ('hit', 'no_hit') for b in ('not_reached', 'reached', 'unknown')}


def receiver_database(series):
    """How many episodes pass every comparison of the receiver database with the coordinator records."""
    if series['layout'] != 'reserve':
        return None
    eps = series['episodes']
    names = ('four_rows', 'binding', 'payload', 'fragments', 'completion_slot')
    return dict(episodes=len(eps), all_checks=sum(e['db_ok'] for e in eps),
                **{name: sum(e['db'][name] for e in eps) for name in names},
                outcome_equal_to_receiver_reply=sum((e['y'] == 1) == e['reply_complete'] for e in eps),
                different=[e['index'] for e in eps if not e['db_ok']])


def patterns(series):
    out = Counter()
    proj = Counter()
    for e in series['episodes']:
        if e['y'] == 0:
            out[' '.join(map(str, e['statuses']))] += 1
            proj[five_slot_projection(e['statuses'])] += 1
    return dict(not_reached_patterns=dict(out), fifth_slot_model=dict(proj))


def service_split(series, strict):
    """Routine tasks: background errors, norm violation and loss of the task are three facts."""
    t = Counter()
    for e in series['episodes']:
        if e['extra']:
            continue
        t['routine_tasks'] += 1
        lost = e['y'] == 0
        t['lost'] += lost
        t['background_error_free'] += e['errors'] == 0
        t['norm_met'] += norm_ok(e, strict)
        t['lost_with_error_free_background'] += lost and e['errors'] == 0
        t['lost_with_norm_met'] += lost and norm_ok(e, strict)
        # Both norms for every series: strict = 0 errors of 4, loose = at most 1 error of 4 (the pilot norm).
        t['strict_norm_met'] += norm_ok(e, True)
        t['loose_norm_met'] += norm_ok(e, False)
        t['lost_with_strict_norm_met'] += lost and norm_ok(e, True)
        t['lost_with_loose_norm_met'] += lost and norm_ok(e, False)
        t['lost_with_exactly_one_background_error'] += lost and e['errors'] == 1
        t['completed_with_background_errors'] += e['y'] == 1 and e['errors'] > 0
        t['unknown'] += e['y'] is None
    return dict(t)


def timing(series):
    eps = series['episodes']
    out = dict(first_request_to_last_reply_s=(series['last'] - series['first']) / 1e9,
               first_request_to_seal_s=(series['frozen'] - series['first']) / 1e9,
               episode_median_ms=nearest_rank([e['elapsed'] for e in eps], 50) / 1e6,
               episode_max_ms=max(e['elapsed'] for e in eps) / 1e6,
               over_deadline=sum(e['elapsed'] > DEADLINE_NS for e in eps),
               # The pilots' own code counts the time from the request 'prepare', not from the order.
               from_prepare=dict(episode_median_ms=nearest_rank([e['elapsed_from_prepare'] for e in eps], 50) / 1e6,
                                 episode_max_ms=max(e['elapsed_from_prepare'] for e in eps) / 1e6,
                                 over_deadline=sum(e['elapsed_from_prepare'] > DEADLINE_NS for e in eps)),
               first_ns=series['first'], seal_ns=series['frozen'])
    if series['layout'] == 'reserve':
        out['ack_ms'] = {arm: dict(p95=nearest_rank([e['ack'] for e in eps if e['arm'] == arm], 95) / 1e6,
                                   max=max(e['ack'] for e in eps if e['arm'] == arm) / 1e6,
                                   under_250ms=sum(e['ack'] < ACK_LIMIT_NS for e in eps if e['arm'] == arm))
                         for arm in sorted({e['arm'] for e in eps})}
    return out


def by_case(series, arm):
    out = defaultdict(Counter)
    for e in series['episodes']:
        if e['arm'] == arm:
            row = out[e['case']]
            row['extra_not_reached'] += e['extra'] and e['y'] == 0
            row['routine_lost'] += (not e['extra']) and e['y'] == 0
            row['changes'] += e['applied'] != 'a0'
    return {k: dict(v) for k, v in sorted(out.items())}


def report_series(root, name):
    s = load_series(root, name)
    strict = s['layout'] == 'reserve'      # 0 errors; the pilots allowed 1 of 4
    arms = sorted({e['arm'] for e in s['episodes']})
    out = dict(episodes=len(s['episodes']), exchanges=s['calls'], receiver_rows=s['sqlite_rows'],
               journal_mismatches=s['journal_mismatches'], integrity=integrity(s['folder']),
               norm='0 errors, <=100 ms' if strict else '<=1 error of 4, <=100 ms',
               policies=by_arm(s, strict),
               favourable_pairs={a: dict(Counter(pairs(s, a, strict).values())) for a in arms},
               contingency=contingency(s), not_reached=patterns(s),
               contingency_by_task=dict(extra_goal=contingency(s, True), regular=contingency(s, False)),
               receiver_database=receiver_database(s),
               tasks_with_a_kept_coordinate={
                   a: dict(extra=sum(bool(e['stale']) for e in s['episodes'] if e['arm'] == a and e['extra']),
                           routine=sum(bool(e['stale']) for e in s['episodes'] if e['arm'] == a and not e['extra']))
                   for a in arms},
               order_mismatch=None if s['layout'] != 'reserve' else {
                   a: dict(extra=sum(e['state'] == 'different' and e['extra'] for e in s['episodes'] if e['arm'] == a),
                           routine=sum(e['state'] == 'different' and not e['extra'] for e in s['episodes'] if e['arm'] == a),
                           extra_with_kept_coordinate=sum(e['state'] == 'different' and e['extra'] and bool(e['stale'])
                                                          for e in s['episodes'] if e['arm'] == a),
                           routine_with_kept_coordinate=sum(e['state'] == 'different' and not e['extra'] and bool(e['stale'])
                                                            for e in s['episodes'] if e['arm'] == a),
                           changes_outside_mismatch=sum(e['state'] != 'different' and e['applied'] != 'a0'
                                                        for e in s['episodes'] if e['arm'] == a))
                   for a in arms},
               changes_and_background_errors=dict(
                   applied_changes=sum(e['applied'] != 'a0' for e in s['episodes']),
                   background_errors=sum(e['errors'] for e in s['episodes']),
                   episodes_one_error_per_change=sum(e['errors'] == int(e['applied'] != 'a0') for e in s['episodes'])),
               routine_service=service_split(s, strict),
               routine_service_by_arm={a: service_split(dict(s, episodes=[e for e in s['episodes'] if e['arm'] == a]), strict)
                                       for a in arms},
               timing=timing(s))
    if name == 'contrast26':
        out['phase_vs_observable'] = dict(
            decisions=same_decisions(s, 'phase', 'observable'),
            pairs=paired_table(pairs(s, 'phase', strict), pairs(s, 'observable', strict)))
        out['phase_vs_static'] = paired_table(pairs(s, 'phase', strict), pairs(s, 'static', strict))
        out['observable_vs_static'] = paired_table(pairs(s, 'observable', strict), pairs(s, 'static', strict))
        out['recognition_phase_arm'] = recognition(s, 'phase')
        out['by_case'] = {a: by_case(s, a) for a in ('phase', 'observable')}
    if name == 'reservation':
        out['linked_vs_direct'] = dict(
            decisions=same_decisions(s, 'linked', 'direct'),
            pairs=paired_table(pairs(s, 'linked', strict), pairs(s, 'direct', strict)))
        out['phase_vs_direct'] = dict(
            decisions=same_decisions(s, 'phase', 'direct'),
            pairs=paired_table(pairs(s, 'phase', strict), pairs(s, 'direct', strict)))
        out['recognition_linked_arm'] = recognition(s, 'linked')
        out['by_case'] = {a: by_case(s, a) for a in ('phase', 'linked', 'direct')}
    if name == 'pilot2':
        out['PI_phase_vs_G_use'] = paired_extra(s, 'PI_phase', 'G_use')
        out['PI_phase_vs_G_new'] = paired_extra(s, 'PI_phase', 'G_new')
    if name == 'pilot1':
        out['PI_phase_vs_PI_obs'] = paired_extra(s, 'PI_phase', 'PI_obs')
    return out


def paired_extra(series, first, second):
    """Pilot tables compare the two sides separately: wins / losses / ties over blocks."""
    cell = {}
    for e in series['episodes']:
        cell[e['arm'], e['block'], e['extra']] = e
    out = {}
    for extra, label in ((True, 'extra_goal'), (False, 'routine_task')):
        c = Counter()
        for block in sorted({k[1] for k in cell}):
            a, b = cell[first, block, extra], cell[second, block, extra]
            good = lambda e: (e['y'] == (0 if extra else 1)) and norm_ok(e, False)
            c['win' if good(a) and not good(b) else 'loss' if good(b) and not good(a) else 'tie'] += 1
        out[label] = dict(c)
    return out


# ---------------------------------------------------------------- historical series

def historical(root):
    """Deadline scan of the nine-policy series (per-episode rows of summary.json)."""
    path = Path(root) / HIST
    rows = json.loads(path.read_bytes())['rows']
    cell = {}
    for r in rows:
        if r['goal'] is not None and r['goal_time_s'] is not None:
            cell[r['policy'], r['case'], r['block']] = r
    families = sorted({k[1:] for k in cell if k[0] == 'P0'})
    policies = sorted({k[0] for k in cell})
    reached = {p: sum(cell[(p, *f)]['goal'] is True for f in families) for p in policies}

    def prevented(deadline, policy='PI_phase'):
        return sum(cell[('P0', *f)]['goal_time_s'] <= deadline < cell[(policy, *f)]['goal_time_s']
                   for f in families)
    grid = [round(0.05 * k, 2) for k in range(12, 41)]
    scan = {('%.2f' % t): dict(P0=sum(cell[('P0', *f)]['goal_time_s'] <= t for f in families),
                               PI_phase=sum(cell[('PI_phase', *f)]['goal_time_s'] <= t for f in families),
                               prevented=prevented(t)) for t in grid}
    best = max(v['prevented'] for v in scan.values())
    # Exact interval: prevented(t) changes only at observed goal times.
    times = sorted({cell[(p, *f)]['goal_time_s'] for p in ('P0', 'PI_phase') for f in families})
    exact = [(t, prevented(t)) for t in times]
    top = max(n for _, n in exact)
    top_from = next(t for t, n in exact if n == top)
    top_until = next(t for t, n in exact if t > top_from and n != top)
    zero_from = max(cell[('PI_phase', *f)]['goal_time_s'] for f in families)
    extra_ops = Counter(cell[('PI_phase', *f)]['agent_operations'] - cell[('P0', *f)]['agent_operations']
                        for f in families)
    delays = sorted(cell[('PI_phase', *f)]['goal_time_s'] - cell[('P0', *f)]['goal_time_s'] for f in families)
    return dict(source=str(HIST).replace(os.sep, '/'), families=len(families), goals_reached=reached,
                max_goal_time_s=max(r['goal_time_s'] for r in cell.values()),
                scan=scan, max_prevented_on_grid=best,
                deadlines_with_max=[t for t, v in scan.items() if v['prevented'] == best],
                exact_max_prevented=top, exact_max_interval_s=[top_from, top_until],
                zero_prevented_from_s=zero_from,
                prevented_at_1_75=prevented(1.75), prevented_at_1_33=prevented(1.33),
                extra_client_operations={str(k): v for k, v in sorted(extra_ops.items())},
                delay_s=dict(min=delays[0], median=nearest_rank(delays, 50), max=delays[-1]))


# ---------------------------------------------------------------- commit times

def commit_times(git_dir):
    env = dict(os.environ, GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory', GIT_CONFIG_VALUE_0='*')
    out = {}
    for name, hashes in COMMITS.items():
        out[name] = {}
        for role, h in hashes.items():
            text = subprocess.run(['git', '-C', str(git_dir), 'show', '-s', '--format=%H %cI %an', h],
                                  capture_output=True, text=True, env=env, check=True).stdout.split()
            out[name][role] = dict(commit=text[0][:7], time=text[1], author=' '.join(text[2:]))
    return out


def clock_bounds(commits, timings):
    """One unknown offset x maps the coordinator's monotonic clock to wall time.

    If every run started after its program commit and ended before its data
    commit, x lies in the intersection of the intervals below (seconds).
    A non-empty intersection is a necessary condition, not a proof of order.
    """
    epoch = lambda t: datetime.fromisoformat(t).timestamp()
    lows, highs = [], []
    for name, t in timings.items():
        lows.append(epoch(commits[name]['program']['time']) - t['first_ns'] / 1e9)
        highs.append(epoch(commits[name]['data']['time']) - t['seal_ns'] / 1e9)
    low, high = max(lows), min(highs)
    out = dict(consistent=low <= high, offset_interval_width_s=high - low)
    for name, t in timings.items():
        c = commits[name]
        out[name] = dict(
            plan_to_program_s=epoch(c['program']['time']) - epoch(c['plan']['time']),
            program_to_data_commit_s=epoch(c['data']['time']) - epoch(c['program']['time']),
            collection_s=t['first_request_to_seal_s'],
            program_commit_to_run_start_s=[low + t['first_ns'] / 1e9 - epoch(c['program']['time']),
                                           high + t['first_ns'] / 1e9 - epoch(c['program']['time'])],
            run_end_to_data_commit_s=[epoch(c['data']['time']) - high - t['seal_ns'] / 1e9,
                                      epoch(c['data']['time']) - low - t['seal_ns'] / 1e9])
    return out


def consistency(series):
    """Checks that must hold for the recount to be usable; reported, and reflected in the exit status."""
    problems = []
    for name, s in series.items():
        if s['integrity']['mismatched']:
            problems.append(name + ': files differ from index.json')
        if s['journal_mismatches']:
            problems.append(name + ': replies in calls.jsonl differ from the node journals')
        db = s['receiver_database']
        if db is not None and (db['all_checks'] != db['episodes']
                               or db['outcome_equal_to_receiver_reply'] != db['episodes']):
            problems.append(name + ': receiver database differs from the coordinator records')
    return dict(consistent=not problems, problems=problems)


def build(root, git_dir=None):
    series = {name: report_series(root, name) for name in SERIES}
    out = dict(evidence_kind='recount of old journals; no new measurement',
               series=series, consistency=consistency(series),
               historical=historical(root))
    if git_dir:
        commits = commit_times(git_dir)
        out['commits'] = commits
        out['clock'] = clock_bounds(commits, {n: out['series'][n]['timing'] for n in SERIES})
    return out


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', default=str(ROOT))
    p.add_argument('--git', default=None, help='repository for read-only git show')
    p.add_argument('--write', action='store_true', help='write recount.json next to this file')
    args = p.parse_args(argv)
    result = build(args.root, args.git)
    text = json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False)
    if args.write:
        with open(HERE / 'recount.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(text + '\n')
    c = result['series']['contrast26']
    print('contrast26 episodes', c['episodes'], 'exchanges', c['exchanges'], 'receiver rows', c['receiver_rows'])
    for arm, row in c['policies'].items():
        print(' ', arm, 'extra not reached %d/%d' % (row['extra_not_reached'], row['extra_tasks']),
              'routine completed %d/%d' % (row['routine_completed'], row['routine_tasks']),
              'favourable', c['favourable_pairs'][arm], 'applied', row['applied'])
    print('  phase vs observable', c['phase_vs_observable'])
    for name in ('pilot1', 'pilot2', 'reservation'):
        s = result['series'][name]
        print(name, 'episodes', s['episodes'], 'exchanges', s['exchanges'])
        for arm, row in s['policies'].items():
            print('  %-10s extra not reached (with norm) %d/%d, routine completed (with norm) %d/%d, background errors %d/%d'
                  % (arm, row['extra_not_reached_with_norm'], row['extra_tasks'],
                     row['routine_completed_with_norm'], row['routine_tasks'],
                     row['background_errors'], row['background_requests']))
    for name in SERIES:
        s = result['series'][name]
        print(name, 'contingency', s['contingency'], '| collection %.1f s' % s['timing']['first_request_to_seal_s'])
        t = s['contingency_by_task']
        print('  task not completed: with the additional goal %d, regular %d'
              % (t['extra_goal']['hit/not_reached'] + t['extra_goal']['no_hit/not_reached'],
                 t['regular']['hit/not_reached'] + t['regular']['no_hit/not_reached']))
        db = s['receiver_database']
        if db is None:
            print('  receiver database: none in this series (outcome from the receiver replies and journal)')
        else:
            print('  receiver database: all checks %d of %d, outcome equal to the receiver reply %d of %d, different %s'
                  % (db['all_checks'], db['episodes'], db['outcome_equal_to_receiver_reply'], db['episodes'],
                     db['different']))
    print('consistency', result['consistency'])
    h = result['historical']
    print('historical: families', h['families'], 'max prevented on grid', h['max_prevented_on_grid'],
          'at', h['deadlines_with_max'], 'exact interval', h['exact_max_interval_s'],
          'zero from', h['zero_prevented_from_s'])
    if 'clock' in result:
        print('clock', json.dumps(result['clock'], sort_keys=True))
    return result


if __name__ == '__main__':
    sys.exit(0 if main()['consistency']['consistent'] else 1)
