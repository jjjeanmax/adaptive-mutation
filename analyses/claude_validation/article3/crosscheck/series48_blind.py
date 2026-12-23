"""X48 blind recount of the series ledger48 and disagreement48 (message-15 round).

Evidence kind: recount of old journals. Nothing here is a new measurement.

Reads ONLY the files of <series>/observed: truth.jsonl, calls.jsonl, issued.jsonl,
service.jsonl, recorder.jsonl, source.jsonl, allocation.json, index.json and the two
SQLite files (opened read-only and immutable).  No module of the series author and no
module of the lead is imported; nothing is written next to the inputs.

Hidden labels (truth.jsonl: block, case, extra, policy, reference; allocation.json) are
used only to group and to score.  They are never an input of a rule here: this program
does not recompute any decision, it only reads what was recorded.

Definitions taken from the code of the series author (read, not imported):
  completed task (y=1)  closed_loop/verify.py:49-83  three task parts with status 200,
                        the receipt of the third part arrived <= 3000 ms after the
                        assignment request was sent; y=0 when not completed and the
                        fourth receipt arrived <= 3000 ms; otherwise unknown (None)
  time origin           closed_loop/audit_reservation.py:81-82,150 (order['sent'])
  goal reached          additional task (extra=True) with y=1; ledger48/score.py:246
  background norm       ledger48/score.py:242 (no errors and no late) with
                        verify.py:60-66: error = work status != 200,
                        late = work status 200 and total > 100 ms
  strict task success   ledger48/score.py:246-247 + contrast26/audit.py:378-381
  successful pair       ledger48/score.py:255: additional task strict AND regular strict
  confirmation time     audit_reservation.py:157: arrival of the reply to 'accept'
                        minus order['sent'], limit 250 ms (contrast26/audit.py:302)

Usage:  python -X utf8 -B x48_recount.py <closed_loop directory> [--out FILE]
Exit status: 0 recount finished and all internal cross-checks hold, 1 a cross-check
failed, 2 a series is absent.
"""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

MS = 1_000_000
MODES = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')
CASES = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
SERIES = ('ledger48', 'disagreement48')
LEVELS = (('phase', 'ledger_phase'), ('observable', 'ledger_direct'))
SAME_LEVEL = (('phase', 'observable'), ('ledger_phase', 'ledger_direct'))
PROBLEMS = []


def problem(series, text):
    PROBLEMS.append(series + ': ' + text)


def digest(raw):
    return sha256(raw).hexdigest()


def jsonl(path):
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def ro(path):
    return sqlite3.connect('file:' + path.resolve().as_posix() + '?mode=ro&immutable=1', uri=True)


def load(series, folder):
    """Return one record per assigned task, joined only by recorded identifiers."""
    index = json.loads((folder / 'index.json').read_bytes())
    for name, expected in index.items():
        if digest((folder / name).read_bytes()) != expected:
            problem(series, 'sha256 of ' + name + ' differs from index.json')
    truth = jsonl(folder / 'truth.jsonl')[1:]
    calls = jsonl(folder / 'calls.jsonl')
    issued = jsonl(folder / 'issued.jsonl')
    service = jsonl(folder / 'service.jsonl')
    recorder = jsonl(folder / 'recorder.jsonl')[1:]
    source = jsonl(folder / 'source.jsonl')[1:]
    allocation = json.loads((folder / 'allocation.json').read_bytes())

    def ident(row):
        who = row['identity']
        return who['session'], who['task'], who['operation']

    by_calls, by_issued, by_service, by_recorder, by_source = (defaultdict(list) for _ in range(5))
    for row in calls:
        by_calls[ident(row['reply'])].append(row)
    for row in issued:
        by_issued[ident(row)].append(row)
    for row in service:
        by_service[ident(row)].append(row)
    for row in recorder:
        by_recorder[ident(row)].append(row)
    for row in source:
        by_source[ident(row)].append(row)

    db = ro(folder / 'recipient.sqlite')
    reservations = {}
    for session, task, operation, box in db.execute('SELECT session,task,operation,box FROM reservations'):
        if (session, task, operation) in reservations:
            problem(series, 'two reservations for one identity')
        reservations[session, task, operation] = box
    receipts = defaultdict(dict)
    for box, slot, payload, fragment in db.execute('SELECT box,slot,payload,fragment FROM receipts'):
        receipts[box][slot] = (bytes(payload), fragment)
    db.close()

    box_place = {}
    for g, group in enumerate(allocation):
        for j, pair in enumerate(group['pairs']):
            for box in pair:
                box_place[box] = (g, j)

    records = {}
    seen_ids = set()
    for ref in truth:
        who = ident(ref)
        op = who[2]
        if seen_ids.intersection(who):
            problem(series, 'identifier reused')
        seen_ids.update(who)
        mode = ref['policy']
        key = (ref['block'], ref['case'], ref['extra'])
        if (mode, key) in records:
            problem(series, 'key repeated inside a mode')
        c, i, s, r, src = by_calls[who], by_issued[who], by_service[who], by_recorder[who], by_source[who]
        kinds = [(row['peer'], row['reply']['kind']) for row in c]
        expected_kinds = ([('source', 'next'), ('service', 'prepare'), ('recorder', 'reserve'),
                           ('recorder', 'accept'), ('service', 'check'), ('service', 'apply')]
                          + [('service', 'step'), ('recorder', 'receipt')] * 4)
        if kinds != expected_kinds or len(i) != 2 or len(s) != 7 or len(r) != 6 or len(src) != 1:
            problem(series, 'incomplete records for operation ' + op)
            continue
        # every call copy equals the journal of the peer that produced the reply
        own = {'source': iter(src), 'service': iter(s), 'recorder': iter(r)}
        for row in c:
            if row['reply'] != next(own[row['peer']]):
                problem(series, 'calls.jsonl differs from the journal of ' + row['peer'] + ' for ' + op)
        order, first, reserve, accept, check, apply = c[:6]
        steps, recs = c[6::2], c[7::2]
        frame, decision = i
        if 'answer' not in frame or 'candidate' not in decision:
            problem(series, 'order of issued rows for ' + op)
        start = order['sent']
        assignment = order['reply']['answer']
        if assignment['policy'] != mode or frame['answer']['policy'] != mode:
            problem(series, 'mode label differs between truth, source and issued for ' + op)
        box = first['reply']['answer']['target']
        if reservations.get(who) != box or reserve['reply']['answer']['box'] != box:
            problem(series, 'reservation box differs for ' + op)
        # plan cross-check of the key: allocation group and pair index
        place = box_place.get(box)
        if place != (ref['block'] * len(CASES) + CASES.index(ref['case']),
                     int(ref['extra']) * len(MODES) + MODES.index(mode)):
            problem(series, 'box is not in the allocation cell of its key for ' + op)

        proposed = frame['answer']['selected']
        if decision['candidate'] != proposed:
            problem(series, 'candidate differs from the issued selection for ' + op)
        admitted = decision['entry']['action']
        if apply['inputs']['action'] != admitted:
            problem(series, 'apply request differs from the admitted action for ' + op)
        final = apply['reply']['answer']
        applied = final['applied']
        if (final['port_changed'], final['route_changed']) != (applied == 'aE', applied == 'aS'):
            problem(series, 'apply reply flags inconsistent for ' + op)

        # outcome, three records: service journal, recipient database, recorder replies
        parts = 0
        complete_at = None
        errors = late = 0
        profile = []
        stored = receipts.get(box, {})
        fragments = 0
        for n, (step, rec) in enumerate(zip(steps, recs), 1):
            row = step['reply']['answer']['row']
            if row['slot'] != n or rec['inputs'].get('observed') != row or rec['inputs'].get('box') != box:
                problem(series, 'receipt input differs from the step row for ' + op)
            payload, fragment = stored.get(n, (None, None))
            raw = (json.dumps(row, sort_keys=True, separators=(',', ':')) + '\n').encode()
            if payload != raw:
                problem(series, 'stored payload differs from the step row for ' + op)
            work, task = row['work'], row['task']
            if work['status'] == 200:
                if work['value'] != digest(f'{op}/work/{n}'.encode()):
                    problem(series, 'work value wrong for ' + op)
                slow = work['total'] > 100 * MS
                late += slow
                wtoken = 'L' if slow else 'W'
            else:
                errors += 1
                wtoken = 'E'
            status = task['status']
            got = None
            if status == 200:
                parts += 1
                got = digest(f'{op}/task/{parts}'.encode())
                if task['part'] != parts or task['value'] != got:
                    problem(series, 'task value wrong for ' + op)
                if parts == 3:
                    complete_at = rec['arrived'] - start
                ttoken = 'p' + str(parts)
            else:
                ttoken = {410: 'x', 'renewed': 'r', 'done': 'd'}[status]
            if fragment != got:
                problem(series, 'stored fragment differs for ' + op)
            fragments += fragment is not None
            reply = rec['reply']['answer']
            if (reply['count'], reply['complete'], reply['slot'], reply['work_ok']) != (
                    parts, parts == 3, n, work['status'] == 200):
                problem(series, 'recorder reply differs from the recount for ' + op)
            profile.append(ttoken + wtoken)
        if fragments != parts or len(stored) != 4:
            problem(series, 'database fragment count differs for ' + op)
        end = recs[-1]['arrived'] - start
        if complete_at is not None and complete_at <= 3000 * MS:
            y = 1
        elif end <= 3000 * MS:
            y = 0
        else:
            y = None
        norm = errors == 0 and late == 0
        extra = ref['extra']
        target = None if y is None else (1 - y if extra else y)
        if target == 0 or not norm:
            strict = 0
        elif target == 1:
            strict = 1
        else:
            strict = None
        grant, distorted = assignment['grant'], assignment['distorted']
        order_state = 'absent' if grant is None else 'match' if grant == box else 'different'
        ledger = reserve['reply']['answer'].get('ledger')
        if ledger is None:
            ledger_state = 'none'
        else:
            totals, limits = Counter(), {}
            for lbox, threshold, _, delta in ledger:
                totals[lbox] += delta
                limits[lbox] = threshold
            short = [b for b in totals if totals[b] < limits[b]]
            if len(totals) != 2 or box not in totals or len(short) != 1:
                ledger_state = 'ambiguous'
            else:
                ledger_state = 'needed' if short[0] == box else 'elsewhere'
        work_totals = [step['reply']['answer']['row']['work']['total'] for step in steps]
        records[mode, key] = dict(
            order_state=order_state, ledger_state=ledger_state, distorted=distorted is not None,
            max_work_total=max(work_totals),
            mode=mode, key=key, extra=extra, case=ref['case'], block=ref['block'], op=op,
            link=ref['link'], seed=assignment['seed'], proposed=proposed, admitted=admitted,
            admit_reason=decision['entry']['reason'], applied=applied, y=y, parts=parts,
            errors=errors, late=late, norm=norm, strict=strict, profile=' '.join(profile),
            ack=accept['arrived'] - start, complete_at=complete_at, end=end,
            reason=frame['answer'].get('reason'), evidence=frame['answer'].get('evidence'),
            phases=frame['answer'].get('phases'), valid=frame['answer'].get('valid'),
            age=final['age'], grant=assignment['grant'], target=box,
            ledger_present=reserve['reply']['answer'].get('ledger') is not None)
    if len(records) != len(truth):
        problem(series, 'number of joined tasks %d differs from assignments %d' % (len(records), len(truth)))
    return records


def favorable(a, b):
    if a == 0 or b == 0:
        return 0
    return 1 if a == b == 1 else None


def keys_of(records, mode):
    return sorted((k for m, k in records if m == mode), key=lambda k: (k[0], CASES.index(k[1]), k[2]))


def pairs_of(records, mode):
    out = {}
    for block, case, extra in keys_of(records, mode):
        if extra:
            continue
        reg, add = records[mode, (block, case, False)], records[mode, (block, case, True)]
        out[block, case] = dict(success=favorable(add['strict'], reg['strict']),
                                state=(reg['y'], add['y']), reg=reg, add=add)
    return out


def step1(records):
    result = {}
    for mode in MODES:
        rows = [records[mode, k] for k in keys_of(records, mode)]
        add = [r for r in rows if r['extra']]
        reg = [r for r in rows if not r['extra']]
        pairs = pairs_of(records, mode)
        result[mode] = dict(
            tasks=len(rows), regular=len(reg), additional=len(add), pairs=len(pairs),
            executed_changes=sum(r['applied'] != 'a0' for r in rows),
            executed_changes_regular=sum(r['applied'] != 'a0' for r in reg),
            executed_changes_additional=sum(r['applied'] != 'a0' for r in add),
            applied=dict(Counter(r['applied'] for r in rows)),
            additional_goal_not_reached=sum(r['y'] == 0 for r in add),
            additional_goal_reached=sum(r['y'] == 1 for r in add),
            regular_failed=sum(r['y'] == 0 for r in reg),
            regular_completed=sum(r['y'] == 1 for r in reg),
            unknown_outcomes=sum(r['y'] is None for r in rows),
            successful_pairs=sum(p['success'] == 1 for p in pairs.values()),
            unknown_pairs=sum(p['success'] is None for p in pairs.values()),
            pairs_regular_completed_and_goal_not_reached=sum(p['state'] == (1, 0) for p in pairs.values()),
            background_requests=4 * len(rows),
            background_errors=sum(r['errors'] for r in rows),
            background_over_100ms=sum(r['late'] for r in rows),
            background_error_or_over_100ms=sum(r['errors'] + r['late'] for r in rows),
            tasks_norm_violated=sum(not r['norm'] for r in rows),
            tasks_norm_violated_regular=sum(not r['norm'] for r in reg),
            tasks_norm_violated_additional=sum(not r['norm'] for r in add),
            confirmations_at_or_after_250ms=sum(r['ack'] >= 250 * MS for r in rows),
            max_confirmation_ns=max(r['ack'] for r in rows),
            change_by_outcome=dict(sorted(Counter(
                '%s applied=%s y=%s' % ('additional' if r['extra'] else 'regular',
                                        'change' if r['applied'] != 'a0' else 'a0', r['y'])
                for r in rows).items())),
            distinct_seeds=len({r['seed'] for r in rows}),
            max_completion_ns=max(r['complete_at'] for r in rows if r['complete_at'] is not None),
            max_background_total_ns=max(r['max_work_total'] for r in rows),
            max_last_receipt_ns=max(r['end'] for r in rows),
            max_apply_age_ns=max(r['age'] for r in rows),
            inputs=dict(sorted(Counter(
                'order=%s ledger=%s distorted=%d -> %s' % (
                    r['order_state'], r['ledger_state'], r['distorted'],
                    'change' if r['proposed'] != 'a0' else 'a0') for r in rows).items())),
            regular_strict=sum(r['strict'] == 1 for r in reg),
            additional_strict=sum(r['strict'] == 1 for r in add),
            # failure of the task and violation of the background norm, separately
            regular_failed_norm_met=sum(r['y'] == 0 and r['norm'] for r in reg),
            regular_failed_norm_violated=sum(r['y'] == 0 and not r['norm'] for r in reg),
            regular_completed_norm_violated=sum(r['y'] == 1 and not r['norm'] for r in reg),
            additional_not_reached_norm_met=sum(r['y'] == 0 and r['norm'] for r in add),
            additional_not_reached_norm_violated=sum(r['y'] == 0 and not r['norm'] for r in add),
            additional_reached_norm_violated=sum(r['y'] == 1 and not r['norm'] for r in add),
            proposed=dict(Counter(r['proposed'] for r in rows)),
            admitted=dict(Counter(r['admitted'] for r in rows)),
            admit_reasons=dict(Counter(r['admit_reason'] for r in rows)),
            evidence=dict(Counter(str(r['reason']) + '|' + str(r['evidence']) for r in rows)),
        )
    return result


def step2(records):
    result = {}
    for first, second in LEVELS:
        name = first + ' -> ' + second
        keys = keys_of(records, first)
        if keys != keys_of(records, second):
            raise SystemExit('keys differ')
        action = Counter()
        outcome = Counter()
        cases_action = Counter()
        cases_outcome = Counter()
        norm = Counter()
        inputs = Counter()
        seeds_equal = 0
        listed = []
        for k in keys:
            a, b = records[first, k], records[second, k]
            seeds_equal += a['seed'] == b['seed']
            role = 'additional' if k[2] else 'regular'
            if (a['order_state'], a['ledger_state'], a['distorted']) != (
                    b['order_state'], b['ledger_state'], b['distorted']):
                inputs['INPUT STATES DIFFER BETWEEN MODES'] += 1
            if a['applied'] != b['applied']:
                inputs['%s order=%s ledger=%s distorted=%d' % (
                    role, a['order_state'], a['ledger_state'], a['distorted'])] += 1
                action[role] += 1
                action[role + ' ' + a['applied'] + '->' + b['applied']] += 1
                cases_action[role + ' ' + k[1] + ' ' + a['link']] += 1
            if a['y'] != b['y']:
                direction = {(1, 0): 'completed->not', (0, 1): 'not->completed'}.get((a['y'], b['y']), 'unknown')
                outcome[role + ' ' + direction] += 1
                outcome[role] += 1
                cases_outcome[role + ' ' + direction + ' ' + k[1] + ' ' + a['link']] += 1
                outcome[role + ' ' + direction + (' action differs' if a['applied'] != b['applied']
                                                  else ' action equal')] += 1
            if a['norm'] != b['norm']:
                norm[role + (' met->violated' if a['norm'] else ' violated->met')] += 1
            if a['applied'] != b['applied'] or a['y'] != b['y']:
                listed.append(dict(block=k[0], case=k[1], extra=k[2], link=a['link'],
                                   applied=[a['applied'], b['applied']], y=[a['y'], b['y']],
                                   norm=[a['norm'], b['norm']], profile=[a['profile'], b['profile']],
                                   errors=[a['errors'], b['errors']],
                                   evidence=[a['evidence'], b['evidence']],
                                   reason=[a['reason'], b['reason']]))
        pa, pb = pairs_of(records, first), pairs_of(records, second)
        transitions = Counter()
        success = Counter()
        why = Counter()
        for k in pa:
            sa, sb = pa[k]['state'], pb[k]['state']
            transitions['reg%s,add%s -> reg%s,add%s' % (*sa, *sb)] += 1
            xa, xb = pa[k]['success'], pb[k]['success']
            label = {(1, 1): 'both', (1, 0): 'only_first', (0, 1): 'only_second',
                     (0, 0): 'neither'}.get((xa, xb), 'unknown')
            success[label] += 1
            if xa != xb or sa != sb:
                def text(p):
                    return 'reg y=%s norm=%s | add y=%s norm=%s' % (
                        p['reg']['y'], int(p['reg']['norm']), p['add']['y'], int(p['add']['norm']))
                why[label + ': ' + text(pa[k]) + '  =>  ' + text(pb[k])] += 1
        result[name] = dict(
            tasks=len(keys), seeds_equal=seeds_equal,
            action_differs=action['regular'] + action['additional'],
            action_differs_by=dict(sorted(action.items())),
            action_differs_by_case_link=dict(sorted(cases_action.items())),
            action_differs_by_inputs=dict(sorted(inputs.items())),
            outcome_differs=outcome['regular'] + outcome['additional'],
            outcome_differs_by=dict(sorted(outcome.items())),
            outcome_differs_by_case_link=dict(sorted(cases_outcome.items())),
            norm_differs=dict(sorted(norm.items())),
            pairs=len(pa), pair_transitions=dict(sorted(transitions.items())),
            pair_states_first=dict(sorted(Counter('reg%s,add%s' % p['state'] for p in pa.values()).items())),
            pair_states_second=dict(sorted(Counter('reg%s,add%s' % p['state'] for p in pb.values()).items())),
            pair_success=dict(sorted(success.items())),
            successful_first=sum(p['success'] == 1 for p in pa.values()),
            successful_second=sum(p['success'] == 1 for p in pb.values()),
            pair_changes_explained=dict(sorted(why.items())),
            differing_tasks=listed)
    return result


def step3(records):
    result = {}
    for first, second in SAME_LEVEL:
        keys = keys_of(records, first)
        entry = dict(tasks=len(keys))
        for stage in ('proposed', 'admitted', 'applied', 'y', 'norm', 'strict', 'profile'):
            entry['equal_' + stage] = sum(records[first, k][stage] == records[second, k][stage] for k in keys)
        pa, pb = pairs_of(records, first), pairs_of(records, second)
        entry['pair_success_equal'] = sum(pa[k]['success'] == pb[k]['success'] for k in pa)
        entry['pair_state_equal'] = sum(pa[k]['state'] == pb[k]['state'] for k in pa)
        entry['pairs'] = len(pa)
        result[first + ' = ' + second] = entry
    profiles = {}
    for mode in MODES:
        rows = [records[mode, k] for k in keys_of(records, mode)]
        for role, extra in (('regular', False), ('additional', True)):
            sel = [r for r in rows if r['extra'] == extra and r['y'] != 1]
            profiles[mode + ' ' + role] = dict(
                not_completed=len(sel),
                profiles=dict(sorted(Counter(r['profile'] + ' | applied=' + r['applied'] for r in sel).items())))
        allp = Counter(r['profile'] + ' | y=' + str(r['y']) for r in rows)
        profiles[mode + ' all'] = dict(sorted(allp.items()))
    return dict(same_level=result, profiles=profiles)


def main(argv):
    base = Path(argv[1])
    out = None
    if '--out' in argv:
        out = Path(argv[argv.index('--out') + 1])
    report = {}
    for series in SERIES:
        folder = base / series / 'observed'
        if not (folder / 'truth.jsonl').is_file():
            print('series absent:', series)
            return 2
        records = load(series, folder)
        report[series] = dict(step1=step1(records), step2=step2(records), step3=step3(records))
    report['problems'] = PROBLEMS
    text = json.dumps(report, ensure_ascii=False, indent=1, sort_keys=True) + '\n'
    if out:
        out.write_bytes(text.encode('utf-8'))
    else:
        sys.stdout.write(text)
    print('problems:', len(PROBLEMS), file=sys.stderr)
    for p in PROBLEMS[:20]:
        print(' ', p, file=sys.stderr)
    return 1 if PROBLEMS else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
