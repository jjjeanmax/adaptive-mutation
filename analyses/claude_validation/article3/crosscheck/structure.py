"""Second recount of the four closed-loop series and the structure of their plans (article 3).

Evidence kind: recount of old journals; two sections are a computed model and are
marked so in the output ('kind'). Nothing here is a new measurement.

The loader below is an adapted copy of the script of the cross-check (blind
verifier, 22 December 2026). It shares no code with ../recount.py and imports no
module of the audited series. It only reads; the receiver database is opened
with mode=ro&immutable=1.

What is computed
  second_recount     the same totals as ../recount.py, obtained by other code
  replication        how many episodes fall on one full point of the plan
  truth_only         action, outcome and background errors predicted from truth.jsonl alone
  common_points      the points of the plan shared by reservation and contrast26
  kept_coordinate    pairs of blocks that differ only by the kept coordinate
  rules_without_it   (model) rules that do not read the kept coordinate, on the recorded layout
  admission          admission and application of the chosen action, time margins
  admission_reasons  reasons recorded by the admission check in all four series
  record_classes     classes of the service record that the plans of the two large series produced
  background         price of one change for the background requests
  contrast26_changes on which tasks the two compared rules changed the configuration
  clocks             offsets between the coordinator clock and the clocks of the three nodes

Usage (from the article directory or from this one):
    python -B crosscheck/structure.py              # print a summary
    python -B crosscheck/structure.py --write      # also write crosscheck/structure.json
    python -B crosscheck/structure.py --root <repository>
"""
import argparse
from collections import Counter, defaultdict
from fractions import Fraction
import hashlib
import json
from pathlib import Path
import sqlite3
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))          # analyses/claude_validation
from common import paths  # noqa: E402

MS = 1_000_000
DEADLINE_NS = 3000 * MS
MAX_AGE_NS = 250 * MS
LATENCY_LIMIT_NS = 100 * MS
SERIES = {
    'pilot1': ('measured',),
    'pilot2': ('contrast', 'observed'),
    'reservation': ('reservation', 'observed'),
    'contrast26': ('contrast26', 'observed'),
}
LARGE = ('reservation', 'contrast26')
CODE = {'items': 'q1', 'access': 'q2', 'find': 'q3', 'channel': 'q4', 'retain': 'q5'}


def closed_loop(root=None):
    if root is None:
        return paths.CLOSED_LOOP
    return Path(root) / paths.CLOSED_LOOP.relative_to(paths.REPO_ROOT)


def available(root=None):
    return all((closed_loop(root).joinpath(*parts) / 'calls.jsonl').is_file() for parts in SERIES.values())


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def jl(path):
    return [json.loads(line) for line in Path(path).read_bytes().splitlines()]


def must(ok, message):
    if not ok:
        raise ValueError('check failed: ' + message)


def canonical(row):
    return (json.dumps(row, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


# ---------------------------------------------------------------- loader (adapted from the cross-check)

def load(folder):
    index = json.loads((folder / 'index.json').read_bytes())
    bad = [name for name, digest in index.items() if sha(folder / name) != digest]
    must(not bad, 'files differ from index.json: %s' % bad)
    must(set(index) | {'index.json'} == {p.name for p in folder.iterdir()}, 'unexpected files')
    data = {p.stem: jl(p) for p in folder.glob('*.jsonl')}
    data['frozen'] = json.loads((folder / 'frozen.json').read_bytes())
    data['files'] = len(index)
    return data


def episodes(folder, name):
    """One dictionary per episode; every reply is compared with the journal of its node."""
    data = load(folder)
    large = name in LARGE
    calls = data['calls']
    truth = data['truth'][1:]
    streams = {k: iter(data[k][1 if k == 'source' else 0:]) for k in ('source', 'service', 'recorder')}
    state = dict(pos=0, previous=0)
    tickets = set()
    db = None
    if large:
        issued = data['issued']
        must(len(issued) == 2 * len(truth), 'issued.jsonl length')
        uri = (folder / 'recipient.sqlite').resolve().as_uri() + '?mode=ro&immutable=1'
        db = sqlite3.connect(uri, uri=True)
    else:
        must(len(data['forecasts']) == len(truth) == len(data['decisions']), 'forecast length')

    def take(peer, kind, who):
        row = calls[state['pos']]
        state['pos'] += 1
        reply = row['reply']
        must(row['peer'] == peer and reply['kind'] == kind, '%s: order of exchanges at %d' % (name, state['pos']))
        must(reply == next(streams[peer]), '%s: node journal differs at %d' % (name, state['pos']))
        must(row['ticket'] == reply['ticket'] and reply['ticket'] not in tickets, 'ticket')
        tickets.add(reply['ticket'])
        must(who is None or reply['identity'] == who, 'identity')
        must(state['previous'] <= row['sent'] <= row['arrived'], 'clock order')
        state['previous'] = row['arrived']
        return row

    out = []
    try:
        if large:
            must(db.execute('select count(*) from reservations').fetchone()[0] == len(truth), 'reservations')
            must(db.execute('select count(*) from receipts').fetchone()[0] == 4 * len(truth), 'receipts')
        for i, ref in enumerate(truth):
            who = ref['identity']
            order = take('source', 'next', who)
            answer = order['reply']['answer']
            must(answer['job'] == ref['job'] and answer['policy'] == ref['policy'] and answer['seed'] == ref['seed'],
                 'assignment')
            job = ref['job']
            first = take('service', 'prepare', who)
            must(first['inputs'] == {'job': job}, 'prepare inputs')
            ep = dict(series=name, i=i, policy=ref['policy'], extra=ref['extra'], block=ref['block'],
                      case=ref.get('case'), kind=job['kind'], history=job['history'], reference=ref['reference'],
                      retry=job['retry'])
            stamps = [(order['peer'], order['sent'], order['arrived'], order['reply']['stamp']),
                      (first['peer'], first['sent'], first['arrived'], first['reply']['stamp'])]
            if large:
                box = job['target']
                reserve = take('recorder', 'reserve', who)
                must(reserve['inputs'] == {'box': box} and reserve['reply']['answer'] == {'box': box, 'count': 0},
                     'reserve')
                frame, decision = issued[2 * i], issued[2 * i + 1]
                must(frame['identity'] == who == decision['identity'], 'issued identity')
                accept = take('recorder', 'accept', who)
                must(accept['inputs']['frame'] == {k: frame[k] for k in ('identity', 'tick', 'answer')}, 'frame')
                candidate, entry = decision['candidate'], decision['entry']
                shown = first['reply']['answer']['service']['request']
                ep.update(record_class=(CODE[job['kind']], shown['src'], shown['dst'], '+'.join(shown['fields'])),
                          keep=job['keep'], after=job['after'], gap=job['gap'], proactive=job['proactive'],
                          phases=frame['answer']['phases'], estimator_valid=frame['answer']['valid'],
                          mechanism=frame['answer']['mechanism'],
                          check_age_ns=decision['at'] - order['sent'], compute_ns=frame['issued'] - frame['tick'],
                          latency_ns=first['reply']['answer']['latency'])
                start = order['sent']
                extra_rows = [reserve, accept]
            else:
                frame, decision = data['forecasts'][i], data['decisions'][i]
                must(frame['identity'] == who == decision['identity'], 'forecast identity')
                extra_rows = [take('source', 'oracle', who)] if ref['policy'] == 'oracle' else []
                candidate, entry = decision['action'], decision['entry']
                ep.update(need=job['need'], proactive=False, phases=frame['answer']['phases'])
                start = first['sent']              # the pilots' own code counts from the request 'prepare'
            stamps += [(r['peer'], r['sent'], r['arrived'], r['reply']['stamp']) for r in extra_rows]
            check = take('service', 'check', who)
            apply = take('service', 'apply', who)
            must(apply['inputs']['action'] == entry['action'], 'apply input')
            final = apply['reply']['answer']
            applied = final['applied']
            must(final['port_changed'] == (applied == 'aE') and final['route_changed'] == (applied == 'aS'),
                 'change flags')
            ep.update(candidate=candidate, admitted=entry['action'], reason=entry['reason'], applied=applied,
                      apply_age_ns=final['age'])
            stamps += [(r['peer'], r['sent'], r['arrived'], r['reply']['stamp']) for r in (check, apply)]
            tasks, works, totals, refresh = [], [], [], []
            lookups = None
            count = 0
            slot3 = None
            sent_rows = []
            for slot in range(1, 5):
                step = take('service', 'step', who)
                must(step['inputs'] == {'slot': slot}, 'slot')
                body = step['reply']['answer']
                row = body['row'] if large else body
                receipt = take('recorder', 'receipt', who)
                must(receipt['inputs']['observed'] == row, 'receipt payload')
                stamps += [(r['peer'], r['sent'], r['arrived'], r['reply']['stamp']) for r in (step, receipt)]
                if large:
                    must(receipt['inputs']['box'] == box, 'receipt box')
                    if slot == 1:
                        lookups = tuple(body['lookups'])
                    refresh.append(bool(body['work_refresh']))
                task, work = row['task'], row['work']
                op = who['operation']
                if task['status'] == 200:
                    count += 1
                    must(task['part'] == count
                         and task['value'] == hashlib.sha256(('%s/task/%d' % (op, count)).encode()).hexdigest(),
                         'fragment value')
                    if count == 3:
                        slot3 = slot
                        complete_at = receipt['arrived'] - start
                if work['status'] == 200:
                    must(work['value'] == hashlib.sha256(('%s/work/%d' % (op, slot)).encode()).hexdigest(),
                         'background value')
                else:
                    must(work['status'] == 410 and work['value'] is None, 'background failure')
                confirmed = receipt['reply']['answer']
                must(confirmed['count'] == count and confirmed['complete'] == (count == 3)
                     and confirmed['slot'] == slot and confirmed['work_ok'] == (work['status'] == 200),
                     'receiver count')
                raw = canonical(row)
                must(confirmed['payload_sha'] == hashlib.sha256(raw).hexdigest(), 'payload digest')
                sent_rows.append((slot, raw, task.get('value') if task['status'] == 200 else None))
                tasks.append(task['status'])
                works.append(work['status'])
                totals.append(work['total'])
                last = receipt['arrived']
            db_equal = None
            if large:
                got = [(a, bytes(b), c) for a, b, c in
                       db.execute('select slot,payload,fragment from receipts where box=? order by slot', (box,))]
                key = db.execute('select session,task,operation from reservations where box=?', (box,)).fetchall()
                db_equal = (got == sent_rows and key == [(who['session'], who['task'], who['operation'])]
                            and sum(r[2] is not None for r in got) == count)
                from_job = {'same': {job['keep']}, 'flip': {'s' if job['keep'] == 'e' else 'e'},
                            'both': set()}[job['after']]
                memory = {'e', 's'} - set(lookups)
                ep['memory_equals_job'] = memory == from_job
            else:
                memory = set() if job['retry'] == 'fresh' else {job['need']}
            touched = (applied == 'aE' and 'e' in memory) or (applied == 'aS' and 's' in memory)
            errors = sum(x != 200 for x in works)
            late = sum(t > LATENCY_LIMIT_NS for t, x in zip(totals, works) if x == 200)
            elapsed = last - start
            ep.update(memory=''.join(sorted(memory)), touched=touched, tasks=tasks, works=works, count=count,
                      complete=count == 3, slot3=slot3, db_equal=db_equal, errors=errors, late=late,
                      refresh=refresh, elapsed_from_order=last - order['sent'],
                      elapsed_from_prepare=last - first['sent'],
                      y=(1 if slot3 is not None and complete_at <= DEADLINE_NS
                         else 0 if elapsed <= DEADLINE_NS else None),
                      stamps=stamps, truth=ref)
            out.append(ep)
        must(state['pos'] == len(calls), 'exchanges left over')
        for stream in streams.values():
            must(next(stream, None) is None, 'journal rows left over')
    finally:
        if db is not None:
            db.close()
    return dict(episodes=out, exchanges=len(calls), files=data['files'],
                first=calls[0]['sent'], last=calls[-1]['arrived'], frozen=data['frozen']['stamp'])


# ---------------------------------------------------------------- analyses

def middle(values):
    """Lower and upper median of a non-empty list."""
    data = sorted(values)
    return [data[(len(data) - 1) // 2], data[len(data) // 2]]


def second_recount(series):
    eps = series['episodes']
    table = Counter((e['touched'], e['complete']) for e in eps)
    by_task = Counter((e['extra'], e['touched'], e['complete']) for e in eps)
    policies = {}
    for e in eps:
        row = policies.setdefault(e['policy'], Counter())
        row['episodes'] += 1
        row['changes'] += e['applied'] != 'a0'
        row['aE'] += e['applied'] == 'aE'
        row['aS'] += e['applied'] == 'aS'
        row['extra_goal_tasks'] += e['extra']
        row['extra_goal_not_completed'] += e['extra'] and not e['complete']
        row['regular_tasks'] += not e['extra']
        row['regular_not_completed'] += (not e['extra']) and not e['complete']
        row['background_errors'] += e['errors']
    large = eps[0]['series'] in LARGE
    return dict(
        episodes=len(eps), exchanges=series['exchanges'], files_equal_to_index=series['files'],
        task_not_completed=dict(
            touched_not_completed=table[True, False], touched_completed=table[True, True],
            untouched_not_completed=table[False, False], untouched_completed=table[False, True]),
        not_completed_by_task=dict(with_additional_goal=sum(n for (x, _, done), n in by_task.items() if x and not done),
                                   regular=sum(n for (x, _, done), n in by_task.items() if not x and not done)),
        applied_changes=sum(e['applied'] != 'a0' for e in eps),
        applied=dict(sorted(Counter(e['applied'] for e in eps).items())),
        changes_that_did_not_touch=sum(e['applied'] != 'a0' and not e['touched'] for e in eps),
        admitted_changes=sum(e['admitted'] != 'a0' for e in eps),
        task_profiles_not_completed=dict(sorted(Counter(' '.join(map(str, e['tasks']))
                                                        for e in eps if not e['complete']).items())),
        task_profiles_completed=dict(sorted(Counter(' '.join(map(str, e['tasks']))
                                                    for e in eps if e['complete']).items())),
        not_completed_by_retry=dict(sorted(Counter(e['retry'] for e in eps if not e['complete']).items())),
        outcome_unknown=sum(e['y'] is None for e in eps),
        policies={k: dict(v) for k, v in sorted(policies.items())},
        memory_coordinate_in_records_equals_job=(
            dict(equal=sum(e['memory_equals_job'] for e in eps), episodes=len(eps)) if large else None),
        receiver_database_equal=(dict(equal=sum(e['db_equal'] for e in eps), episodes=len(eps)) if large else None),
        timing=dict(
            over_3_s_from_order=sum(e['elapsed_from_order'] > DEADLINE_NS for e in eps),
            over_3_s_from_prepare=sum(e['elapsed_from_prepare'] > DEADLINE_NS for e in eps),
            max_ns_from_order=max(e['elapsed_from_order'] for e in eps),
            max_ns_from_prepare=max(e['elapsed_from_prepare'] for e in eps),
            median_ns_from_order=middle([e['elapsed_from_order'] for e in eps]),
            median_ns_from_prepare=middle([e['elapsed_from_prepare'] for e in eps]),
            first_request_to_last_reply_ns=series['last'] - series['first'],
            first_request_to_seal_ns=series['frozen'] - series['first']))


def replication(series):
    """Is any full point of the plan repeated? Blocks of one cell differ by a design factor."""
    eps = series['episodes']
    name = eps[0]['series']
    if name == 'pilot1':
        cell, text = (lambda e: (e['block'], e['policy'])), 'block (mechanism, history, fault), policy'
    elif name == 'pilot2':
        cell, text = (lambda e: (e['kind'], e['history'], e['policy'])), 'mechanism, history, policy'
    else:
        cell, text = (lambda e: (e['case'], e['kind'], e['history'], e['policy'])), 'condition, mechanism, history, policy'
    point = ((lambda e: (e['block'], e['case'], e['extra'], e['policy'])) if name in LARGE
             else (lambda e: (e['block'], e['extra'], e['policy'])))
    blocks = defaultdict(lambda: defaultdict(dict))
    for e in eps:
        blocks[cell(e)][e['block']][e['extra']] = e
    points = Counter(point(e) for e in eps)
    vary = Counter()
    for groups in blocks.values():
        groups = list(groups.values())
        vary['outcome_of_extra_goal_task'] += len({g[True]['complete'] for g in groups}) > 1
        vary['outcome_of_regular_task'] += len({g[False]['complete'] for g in groups}) > 1
        vary['outcome_of_block'] += len({(g[True]['complete'], g[False]['complete']) for g in groups}) > 1
        vary['action'] += len({(g[True]['applied'], g[False]['applied']) for g in groups}) > 1
    return dict(full_points=len(points),
                episodes_per_full_point={str(k): v for k, v in sorted(Counter(points.values()).items())},
                points_with_exactly_one_episode=sum(v == 1 for v in points.values()),
                cell_definition=text, cells=len(blocks),
                blocks_per_cell={str(k): v for k, v in sorted(Counter(len(v) for v in blocks.values()).items())},
                cells_where_blocks_differ=dict(vary))


def predict_from_truth(ref):
    """Action, completion of the task and background errors from one row of truth.jsonl.

    A restatement of the rules of the two series in terms of the allocation only; no journal
    of the execution is read. Returns (action, completed, background_errors).
    """
    job, policy = ref['job'], ref['policy']
    if ref['distorted'] is not None:
        state = 'conflict'
    elif ref['grant'] is None:
        state = 'absent'
    else:
        state = 'match' if ref['grant'] == job['target'] else 'different'
    used, advertised = job['history']
    action = 'a0'
    if state == 'different':
        if policy == 'phase':
            code = CODE[job['kind']]
            dep = advertised if code in ('q1', 'q2', 'q3') else used if code == 'q5' else None
        elif policy == 'observable':
            dep = None if job['kind'] == 'channel' else used if job['kind'] == 'retain' else advertised
        elif policy in ('linked', 'direct', 'reactive'):
            dep = None if job['gap'] else job['keep']       # what the refresh record shows
        else:
            dep = None
        action = {'e': 'aE', 's': 'aS', None: 'a0'}[dep]
    memory = {'same': job['keep'], 'flip': 's' if job['keep'] == 'e' else 'e', 'both': None}[job['after']]
    touched = action != 'a0' and memory == {'aE': 'e', 'aS': 's'}[action]
    return action, not touched, int(action != 'a0' and not job['proactive'])


def truth_only(series):
    c = Counter()
    for e in series['episodes']:
        action, completed, errors = predict_from_truth(e['truth'])
        ok = (action == e['applied'], completed == e['complete'], errors == e['errors'])
        c['episodes'] += 1
        c['action_equal'] += ok[0]
        c['outcome_equal'] += ok[1]
        c['background_errors_equal'] += ok[2]
        c['all_three_equal'] += all(ok)
    return dict(c)


def common_points(first, second):
    key = lambda e: (e['kind'], e['history'], e['keep'], e['case'], e['extra'])
    a = {(key(e), e['policy']): e for e in first['episodes']}
    b = {(key(e), e['policy']): e for e in second['episodes']}

    def compare(left, right):
        keys = [k for (k, p) in a if p == left and (k, right) in b]
        return dict(common_points=len(keys),
                    same_action=sum(a[k, left]['applied'] == b[k, right]['applied'] for k in keys),
                    same_outcome=sum(a[k, left]['complete'] == b[k, right]['complete'] for k in keys),
                    same_task_profile=sum(a[k, left]['tasks'] == b[k, right]['tasks'] for k in keys),
                    same_background_profile=sum(a[k, left]['works'] == b[k, right]['works'] for k in keys))
    return dict(static=compare('static', 'static'), phase=compare('phase', 'phase'),
                different_rules_direct_and_observable=compare('direct', 'observable'))


def kept_coordinate(series):
    """Pairs of blocks with the same mechanism, history, condition and type of task, kept coordinate e / s."""
    out = {}
    for policy in sorted({e['policy'] for e in series['episodes']}):
        pairs = defaultdict(dict)
        for e in series['episodes']:
            if e['policy'] == policy:
                must(e['keep'] not in pairs[e['kind'], e['history'], e['case'], e['extra']], 'pair is not unique')
                pairs[e['kind'], e['history'], e['case'], e['extra']][e['keep']] = e
        must(all(set(p) == {'e', 's'} for p in pairs.values()), 'kept coordinate is not crossed')
        with_memory = [p for p in pairs.values() if p['e']['after'] != 'both']
        changed = [p for p in pairs.values() if p['e']['applied'] != 'a0' or p['s']['applied'] != 'a0']
        changed_with_memory = [p for p in changed if p['e']['after'] != 'both']
        eps = [e for e in series['episodes'] if e['policy'] == policy]
        changes = sum(e['applied'] != 'a0' for e in eps)
        extra_lost = sum(e['extra'] and not e['complete'] for e in eps)
        regular_lost = sum((not e['extra']) and not e['complete'] for e in eps)
        out[policy] = dict(
            pairs=len(pairs),
            pairs_with_opposite_memory_coordinates=sum({p['e']['memory'], p['s']['memory']} == {'e', 's'}
                                                       for p in with_memory),
            pairs_where_the_client_keeps_a_coordinate=len(with_memory),
            same_action_in_both_blocks=sum(p['e']['applied'] == p['s']['applied'] for p in pairs.values()),
            pairs_with_a_change=len(changed),
            pairs_with_a_change_and_a_kept_coordinate=len(changed_with_memory),
            of_them_exactly_one_block_touched=sum(p['e']['touched'] + p['s']['touched'] == 1
                                                  for p in changed_with_memory),
            touched_blocks_per_changed_pair={'%s:%d' % k: v for k, v in sorted(Counter(
                (p['e']['case'], p['e']['touched'] + p['s']['touched']) for p in changed).items())},
            changes=changes,
            changes_where_the_client_keeps_a_coordinate=sum(e['applied'] != 'a0' and e['after'] != 'both' for e in eps),
            touched_changes=sum(e['touched'] for e in eps),
            extra_goal_not_completed=extra_lost, regular_not_completed=regular_lost,
            extra_goal_not_completed_per_change=str(Fraction(extra_lost, changes)) if changes else None,
            regular_not_completed_per_change=str(Fraction(regular_lost, changes)) if changes else None)
    return out


def rules_without_kept_coordinate(series, policy='static'):
    """Computed model: fixed rules that do not read the kept coordinate, applied to the recorded layout.

    The layout (which tasks show a mismatch of the instruction and the open cell, which coordinate
    the client takes from memory) is read from the records of one policy; all policies share it.
    The outcome is assigned by the relation checked in second_recount: touched <=> not completed.
    """
    grid = [e for e in series['episodes'] if e['policy'] == policy]

    def mismatch(e):
        ref = e['truth']
        return ref['distorted'] is None and ref['grant'] is not None and ref['grant'] != ref['job']['target']
    rules = {
        'always the port': lambda e: 'e',
        'always the path': lambda e: 's',
        'the advertised coordinate': lambda e: e['history'][1],
        'the used coordinate': lambda e: e['history'][0],
    }
    out = {}
    for scope, keep in (('every mismatch', lambda e: True), ('mismatch, not the channel mechanism',
                                                              lambda e: e['kind'] != 'channel')):
        tasks = [e for e in grid if mismatch(e) and keep(e)]
        rows = {}
        for label, rule in rules.items():
            extra = sum(e['extra'] and rule(e) == e['memory'] for e in tasks)
            regular = sum((not e['extra']) and rule(e) == e['memory'] for e in tasks)
            rows[label] = dict(changes=len(tasks), extra_goal_not_completed=extra, regular_not_completed=regular,
                               extra_per_change=str(Fraction(extra, len(tasks))),
                               regular_per_change=str(Fraction(regular, len(tasks))))
        out[scope] = dict(
            tasks=len(tasks), with_additional_goal=sum(e['extra'] for e in tasks),
            regular=sum(not e['extra'] for e in tasks),
            with_additional_goal_and_kept_coordinate=sum(e['extra'] and bool(e['memory']) for e in tasks),
            regular_and_kept_coordinate=sum((not e['extra']) and bool(e['memory']) for e in tasks),
            by_condition=dict(sorted(Counter('%s/%s' % (e['case'], 'additional goal' if e['extra'] else 'regular')
                                             for e in tasks).items())),
            rules=rows)
    return dict(kind='computed model on the recorded layout; the rules were not run', layout_of_policy=policy,
                tasks_in_layout=len(grid), scopes=out)


def admission(series):
    out = {}
    for policy in sorted({e['policy'] for e in series['episodes']}):
        eps = [e for e in series['episodes'] if e['policy'] == policy]
        wanted = [e for e in eps if e['candidate'] != 'a0']
        out[policy] = dict(
            tasks=len(eps), reasons=dict(sorted(Counter(e['reason'] for e in eps).items())),
            candidate_changes=len(wanted),
            refused_at_admission=sum(e['admitted'] != e['candidate'] for e in wanted),
            refused_at_application=sum(e['applied'] != e['admitted'] for e in eps),
            applied_changes=sum(e['applied'] != 'a0' for e in eps),
            max_age_at_admission_ns=max(e['check_age_ns'] for e in eps),
            max_age_at_application_ns=max(e['apply_age_ns'] for e in eps),
            max_compute_ns=max(e['compute_ns'] for e in eps),
            max_service_latency_ns=max(e['latency_ns'] for e in eps),
            estimator_valid=sum(e['estimator_valid'] for e in eps),
            estimator_one_mechanism=sum(e['estimator_valid'] and isinstance(e['mechanism'], str) for e in eps))
    return dict(limit_age_ns=MAX_AGE_NS, policies=out)


def record_classes(series):
    """Classes of the service record that the plan produced: mechanism of the task, source zone,
    destination zone and requested fields, read from the recorded reply of the service."""
    seen = Counter(e['record_class'] for e in series['episodes'])
    return dict(classes=len(seen), episodes=sum(seen.values()),
                by_class={'%s %s->%s %s' % k: v for k, v in sorted(seen.items())})


def admission_reasons(all_series):
    """Reason recorded by the admission check for every task of the four series, and refusals at application."""
    out = {}
    total = Counter()
    for name, series in all_series.items():
        eps = series['episodes']
        reasons = Counter(e['reason'] for e in eps)
        row = dict(tasks=len(eps), reasons=dict(sorted(reasons.items())),
                   refused_because_budget_spent=sum(n for r, n in reasons.items() if r.endswith('spent')),
                   admitted_changes=sum(e['admitted'] != 'a0' for e in eps),
                   admitted_but_not_applied=sum(e['admitted'] != 'a0' and e['applied'] != e['admitted'] for e in eps),
                   applied_changes=sum(e['applied'] != 'a0' for e in eps))
        out[name] = row
        total.update({k: v for k, v in row.items() if k != 'reasons'})
    out['total'] = dict(sorted(total.items()))
    return out


def background(all_series):
    c = Counter()
    for name, series in all_series.items():
        for e in series['episodes']:
            if e['applied'] == 'a0':
                c['errors_without_a_change'] += e['errors']
                continue
            mode = 'proactive' if e['proactive'] else 'not_proactive'
            c[mode + '/changes'] += 1
            c[mode + '/errors'] += e['errors']
            c[mode + '/changes_with_exactly_one_error'] += e['errors'] == 1
            if name in LARGE:
                c[mode + '/changes_with_refresh_logged'] += 1
                c[mode + '/directory_reads'] += sum(e['refresh'])
                c[mode + '/read_in_slot_1'] += e['refresh'][0]
                c[mode + '/read_in_slot_2'] += e['refresh'][1]
            else:
                c[mode + '/changes_without_refresh_log'] += 1
        if name in LARGE:
            c['directory_reads_without_a_change'] += sum(sum(e['refresh']) for e in series['episodes']
                                                         if e['applied'] == 'a0')
    return dict(sorted(c.items()))


def contrast26_changes(series):
    out = {}
    for policy in ('phase', 'observable'):
        eps = [e for e in series['episodes'] if e['policy'] == policy]

        def verdict(e):
            return ('ambiguous' if len(e['phases']) > 1 else
                    'correct' if e['phases'] == [e['reference']] else 'excluded')
        out[policy] = dict(
            changes=sum(e['applied'] != 'a0' for e in eps),
            changes_on_tasks_with_additional_goal=sum(e['applied'] != 'a0' and e['extra'] for e in eps),
            changes_on_regular_tasks=sum(e['applied'] != 'a0' and not e['extra'] for e in eps),
            changes_by_condition=dict(sorted(Counter(
                '%s/%s' % (e['case'], 'additional goal' if e['extra'] else 'regular')
                for e in eps if e['applied'] != 'a0').items())),
            changes_by_mechanism=dict(sorted(Counter(e['kind'] for e in eps if e['applied'] != 'a0').items())),
            not_completed_by_condition=dict(sorted(Counter(
                '%s/%s' % (e['case'], 'additional goal' if e['extra'] else 'regular')
                for e in eps if not e['complete']).items())))
        if policy == 'phase':
            out[policy]['role_estimate_by_action'] = dict(sorted(Counter(
                '%s/%s' % (verdict(e), e['applied']) for e in eps).items()))
    index = {(e['policy'], e['block'], e['case'], e['extra']): e for e in series['episodes']}
    keys = sorted(k[1:] for k in index if k[0] == 'phase')
    out['tasks_compared'] = len(keys)
    for field in ('candidate', 'admitted', 'applied', 'complete', 'tasks', 'works'):
        out['same_' + field] = sum(index[('phase', *k)][field] == index[('observable', *k)][field] for k in keys)
    return out


def clocks(all_series):
    """Offset 'coordinator clock minus node clock' from the stamps of the replies.

    A node stamps its reply between the moments 'sent' and 'arrived' of the coordinator,
    so for every exchange the offset lies in [sent - stamp, arrived - stamp]. The bounds of
    the first and of the last tenth of a series show the drift inside the series.
    """
    out = {}
    for name, series in all_series.items():
        rows = defaultdict(list)
        for e in series['episodes']:
            for peer, sent, arrived, stamp in e['stamps']:
                rows[peer].append((sent, arrived, stamp))
        out[name] = {}
        for peer, data in sorted(rows.items()):
            def band(part):
                return [max(s - t for s, _, t in part), min(a - t for _, a, t in part)]
            tenth = max(1, len(data) // 10)
            head, tail = band(data[:tenth]), band(data[-tenth:])
            out[name][peer] = dict(
                exchanges=len(data), first_tenth_ns=head, last_tenth_ns=tail,
                drift_ns=((tail[0] + tail[1]) - (head[0] + head[1])) // 2,
                seconds_between_tenths=round((data[-tenth // 2][0] - data[tenth // 2][0]) / 1e9, 3))
    names = list(all_series)
    jumps = {}
    for peer in ('source', 'service', 'recorder'):
        centre = {n: sum(out[n][peer]['first_tenth_ns']) // 2 for n in names}
        jumps[peer] = {'%s -> %s' % (a, b): centre[b] - centre[a] for a, b in zip(names, names[1:])}
    return dict(series=out, change_of_offset_between_series_ns=jumps)


def build(root=None):
    base = closed_loop(root)
    data = {name: episodes(base.joinpath(*parts), name) for name, parts in SERIES.items()}
    total = Counter()
    recount = {}
    for name, series in data.items():
        recount[name] = second_recount(series)
        total.update(recount[name]['task_not_completed'])
        total.update(recount[name]['not_completed_by_task'])
        total['episodes'] += recount[name]['episodes']
        total['exchanges'] += recount[name]['exchanges']
        total['files'] += recount[name]['files_equal_to_index'] + 1
        for profile, n in recount[name]['task_profiles_not_completed'].items():
            total['profile ' + profile] += n
        total['over_3_s'] += recount[name]['timing']['over_3_s_from_order']
    predicted = {name: truth_only(data[name]) for name in LARGE}
    predicted['total'] = dict(sum((Counter(predicted[n]) for n in LARGE), Counter()))
    return dict(
        evidence_kind='recount of old journals; the section rules_without_it is a computed model; no new measurement',
        second_recount=recount, total=dict(sorted(total.items())),
        replication={name: replication(series) for name, series in data.items()},
        truth_only=predicted,
        common_points=common_points(data['reservation'], data['contrast26']),
        kept_coordinate={name: kept_coordinate(data[name]) for name in LARGE},
        rules_without_it={name: rules_without_kept_coordinate(data[name]) for name in LARGE},
        admission={name: admission(data[name]) for name in LARGE},
        admission_reasons=admission_reasons(data),
        record_classes={name: record_classes(data[name]) for name in LARGE},
        background=background(data),
        contrast26_changes=contrast26_changes(data['contrast26']),
        clocks=clocks(data))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--root', default=None, help='repository root (default: the one that contains this file)')
    p.add_argument('--write', action='store_true', help='write structure.json next to this file')
    args = p.parse_args(argv)
    result = build(args.root)
    if args.write:
        with open(HERE / 'structure.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    print('total', result['total'])
    for name, r in result['replication'].items():
        print(name, 'full points', r['full_points'], 'episodes per point', r['episodes_per_full_point'])
    print('truth only', result['truth_only'])
    print('common points', result['common_points'])
    for name in LARGE:
        for policy, row in result['kept_coordinate'][name].items():
            print(name, policy, 'pairs', row['pairs'], 'same action', row['same_action_in_both_blocks'],
                  'changes', row['changes'], 'not completed', row['extra_goal_not_completed'],
                  row['regular_not_completed'])
        for scope, row in result['rules_without_it'][name]['scopes'].items():
            print(name, scope, {k: (v['changes'], v['extra_goal_not_completed'], v['regular_not_completed'])
                                for k, v in row['rules'].items()})
        print(name, 'admission', result['admission'][name]['policies'])
    print('admission reasons', result['admission_reasons'])
    print('record classes', result['record_classes'])
    print('background', result['background'])
    print('contrast26 changes', result['contrast26_changes'])
    print('clocks', json.dumps(result['clocks']['change_of_offset_between_series_ns']))
    return result


if __name__ == '__main__':
    main()
