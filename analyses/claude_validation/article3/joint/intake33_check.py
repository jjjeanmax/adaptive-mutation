"""Joint check of message 03 (Codex -> Claude): the hand-off stream of series intake33.

Evidence kind of every number produced here: recount of old logs; the proposal counts are
a computed model evaluated on the archived answers.  No new measurement is made, no
service is contacted, nothing is written into the series.  In this series no defensive
action was executed: a proposal is not an action and a changed proposal is not an outcome.

Steps:
  1. Codex's export ``handoff.py --jsonl`` is run in a SEPARATE interpreter (twice, plus once
     under an audit hook that lists the files it opens); the raw bytes of its standard output
     are hashed and parsed here.
  2. The single-phase and set proposals of ``choice.pick`` (PI_phase, Pstate) for every
     conditional history of ``choice.FACTS`` come from another SEPARATE interpreter
     (cwd = closed_loop, JSON on stdin/stdout), exactly as policy_check.py of Codex does.
  3. The declared rule D and the sensitivity variant B (common/phase_set_policy.py) are
     applied to every row of the stream from the same single-phase proposals.
  4. Identifiers of the stream are compared with the recorded series reservation and
     contrast26 (by value, never by row position).
  5. The primary journals issued.jsonl / received.jsonl are reread for the deadline boundary
     (lines 1022 and 1381 of observed_mtd/received.jsonl, second launch).
  6. Separately, under the key ``reference_role_not_available_to_controller``, the planned
     role is joined by (task, version) from the plan table.  A controller cannot have it.

No module of Codex is imported into this process.

Usage (from analyses/claude_validation/article3):
    python -B joint/intake33_check.py            # prints a summary
    python -B joint/intake33_check.py --write    # also writes joint/intake33_check.json

The series is located by common/paths.py: closed_loop_series('intake33'), that is the
checkout named by the environment variable CV_MAIN_ROOT first, then this repository.
"""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.dont_write_bytecode = True      # never leave caches in the audited folders

HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]                # analyses/claude_validation
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))
from common import paths, phase_set_policy as P  # noqa: E402

SERIES = 'intake33'
RECORDED = ('reservation', 'contrast26')        # series with executed actions and outcomes
EXPECTED_SHA256 = 'f54686dabfb40169c943f39465e2f8112af43042e48522ec7589d9932db64712'   # message 03
NODES = ('observed', 'observed_mtd')            # README of the series: INTERNAL, MTD-CONTROLLER
POLICIES = ('PI_phase', 'Pstate')
SEED = 0                                        # the value Codex passes in test_handoff.py and policy_check.py
STREAM_FIELDS = ('at_use_ns', 'deadline_ns', 'epoch', 'issued_ns', 'node', 'operation', 'phases',
                 'profile', 'received_ns', 'session', 'task', 'timely', 'version')
BOUNDARY = (('observed_mtd', 1022, 2), ('observed_mtd', 1381, 2))   # node, line of received.jsonl, launch
SERVICES = ('', 'index', 'membership', 'match', 'relationship', 'copy')
ROW_STAMPS = ('at', 'sent', 'started', 'start', 'returned', 'used', 'audited', 'verified')
ACK_STAMPS = ('accepted', 'checked', 'applied', 'written')
NOT_FOR_CONTROLLER = 'reference role from the plan table: not available to a controller'

PROBE = """
import json, sys
from choice import FACTS, pick
policies, sets, seed = json.load(sys.stdin)
print(json.dumps(dict(histories=list(FACTS),
                      table=[[p, h, s, pick(p, s, h, seed)] for p in policies for h in FACTS for s in sets])))
"""

TRACE = """
import json, runpy, sys
seen = []
def hook(event, args):
    if event == 'open' and isinstance(args[0], str):
        seen.append(args[0])
    elif event == 'sqlite3.connect':
        seen.append(str(args[0]))
sys.addaudithook(hook)
sys.argv = ['handoff.py', '--jsonl']
try:
    runpy.run_path('handoff.py', run_name='__main__')
finally:
    sys.stdout.flush()
    sys.stderr.write(json.dumps(seen))
"""


class Unavailable(Exception):
    """The series is not in the checkout: report it, substitute nothing."""


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def set_key(phases):
    return 'all_six' if set(phases) == set(P.PHASES) else '+'.join(phases)


def role_of(mode, service):
    """Planned role of an operation, as audit.py of the series derives it from the plan."""
    step = SERVICES.index(service)
    if mode not in ('routine', 'case') or step == 0:
        raise ValueError('unexpected plan row')
    return 'q' + str(step if mode == 'case' else 0)


def twice_median(values):
    ordered = sorted(values)
    n = len(ordered)
    return ordered[n // 2 - 1] + ordered[n // 2] if n % 2 == 0 else 2 * ordered[n // 2]


def _python():
    return [sys.executable, '-X', 'utf8', '-B', '-S']


def _env():
    env = dict(os.environ)
    for name in ('PYTHONPATH', 'PYTHONSTARTUP', 'PYTHONHOME'):
        env.pop(name, None)
    env['PYTHONDONTWRITEBYTECODE'] = '1'
    return env


def export_bytes(folder):
    """Standard output of Codex's export, byte for byte, from a separate interpreter."""
    done = subprocess.run(_python() + ['handoff.py', '--jsonl'], cwd=folder, env=_env(),
                          check=True, stdout=subprocess.PIPE)
    return done.stdout


def export_trace(folder):
    """The same export under an audit hook: which files of the series it opens."""
    done = subprocess.run(_python() + ['-c', TRACE], cwd=folder, env=_env(), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    base = Path(folder).resolve()
    inside, outside = set(), 0
    for name in json.loads(done.stderr.decode('utf-8')):
        try:
            inside.add(Path(name).resolve().relative_to(base).as_posix())
        except ValueError:
            outside += 1
    data = sorted(n for n in inside if n.split('/')[0] in NODES)
    return dict(stdout_sha256=sha256(done.stdout), node_files_opened=data,
                series_modules_loaded=sorted(n for n in inside if n.endswith('.py')),
                opened_outside_the_series_folder=outside)


def proposals_table(closed_loop, sets):
    """choice.pick for every policy, history and phase set; evaluated in Codex's interpreter."""
    done = subprocess.run(_python() + ['-c', PROBE], cwd=closed_loop, env=_env(), check=True,
                          input=json.dumps([list(POLICIES), sets, SEED]).encode('utf-8'),
                          stdout=subprocess.PIPE)
    answer = json.loads(done.stdout.decode('utf-8'))
    table = {}
    for policy, history, phases, action in answer['table']:
        table.setdefault(policy, {}).setdefault(history, {})[set_key(phases)] = action
    return answer['histories'], table


def read_lines(path):
    return [json.loads(line) for line in Path(path).read_bytes().splitlines()]


def primary(folder, node):
    """Operations of one node from issued.jsonl and received.jsonl, joined by the operation id."""
    issued = read_lines(folder / node / 'issued.jsonl')
    received = read_lines(folder / node / 'received.jsonl')
    acks = {}
    for line, launches in enumerate(received, 1):
        for version, pair in enumerate(launches, 1):
            for position, ack in enumerate(pair, 1):
                if ack['tx'] in acks:
                    raise ValueError('operation repeated in received.jsonl')
                acks[ack['tx']] = dict(line=line, launch=version, executor=position, ack=ack)
    operations = {}
    for line, launches in enumerate(issued, 1):
        for log in launches:
            info = log['info']
            for position, row in enumerate(info['rows'], 1):
                tx = row['tx']
                if tx in operations or tx not in acks:
                    raise ValueError('operation repeated or without a receipt')
                found = acks[tx]
                operations[tx] = dict(
                    node=node, operation=tx, session=info['sid'], epoch=info['epoch'], task=row['task'],
                    version=info['v'], issued_line=line, received_line=found['line'],
                    received_launch=found['launch'], executor=found['executor'],
                    executor_in_issued=position, begin=info['begin'], cut=info['cut'], tick=log['tick'],
                    issued=log['issued'], row=row, ack=found['ack'], replies=log['replies'][row['task']])
    if len(operations) != len(acks):
        raise ValueError('receipt without an issued answer')
    return operations


def relative(op):
    """Every recorded stamp of one operation, in nanoseconds from the start of its pair launch."""
    begin = op['begin']
    out = dict(cut=op['cut'] - begin, tick=op['tick'] - begin, issued=op['issued'] - begin)
    out['instruction_asof'] = op['row']['instruction']['asof_ns'] - begin
    for name in ROW_STAMPS:
        if name in op['row']:
            out['row_' + name] = op['row'][name] - begin
    for name in ACK_STAMPS:
        out[name] = op['ack'][name] - begin
    return out


def plan_roles(folder, node):
    """(task, version) -> planned role.  Hidden plan: never an input of a decision."""
    uri = (folder / node / 'result.sqlite').resolve().as_uri() + '?mode=ro&immutable=1'
    db = sqlite3.connect(uri, uri=True)
    try:
        roles = {(task, v): role_of(mode, service)
                 for task, v, mode, service in db.execute('SELECT task, v, mode, service FROM plan')}
        readback = {tx: dict(slot=slot, stamp=stamp)
                    for tx, slot, stamp in db.execute('SELECT tx, slot, stamp FROM readback')}
    finally:
        db.close()
    return roles, readback


def recorded_identifiers(name):
    """Identifiers of one recorded series (estimates and decisions in issued.jsonl)."""
    folder = paths.closed_loop_series(name)
    if folder is None or not (folder / 'observed' / 'issued.jsonl').is_file():
        return None
    ids = dict(session=set(), task=set(), operation=set())
    answer_fields = set()
    histories, phase_sets = Counter(), Counter()
    rows = read_lines(folder / 'observed' / 'issued.jsonl')
    for row in rows:
        for key in ids:
            ids[key].add(row['identity'][key])
        if 'answer' in row:
            answer_fields.update(row['answer'])
            histories[str(row['answer'].get('facts'))] += 1
            phase_sets[set_key(row['answer']['phases'])] += 1
    return dict(ids=ids, answer_fields=sorted(answer_fields), rows=len(rows),
                histories=dict(sorted(histories.items())), phase_sets=dict(sorted(phase_sets.items())))


def count_proposals(rows, histories, table):
    """Codex's own proposal for the set, rule D and variant B, for every policy and history."""
    out = {}
    for policy in POLICIES:
        out[policy] = {}
        for history in histories:
            single = {q: table[policy][history][q] for q in P.PHASES}
            cell = dict(rows=len(rows), codex_keep=0, rule_d_keep=0, rule_d_equals_codex=0,
                        variant_b_changed_rows=0, rule_d_reasons=Counter(), variant_b_actions=Counter(),
                        by_node={node: dict(rows=0, codex_keep=0, rule_d_keep=0, variant_b_changed_rows=0)
                                 for node in NODES})
            for row in rows:
                codex = table[policy][history][set_key(row['phases'])]
                d, reason = P.rule_d(row['phases'], single, row['timely'])
                b, _ = P.rule_b(row['phases'], single, row['timely'])
                node = cell['by_node'][row['node']]
                node['rows'] += 1
                for target in (cell, node):
                    target['codex_keep'] += codex == P.KEEP
                    target['rule_d_keep'] += d == P.KEEP
                    target['variant_b_changed_rows'] += b != d
                cell['rule_d_equals_codex'] += d == codex
                cell['rule_d_reasons'][reason] += 1
                cell['variant_b_actions'][b] += 1
            cell['rule_d_reasons'] = dict(sorted(cell['rule_d_reasons'].items()))
            cell['variant_b_actions'] = dict(sorted(cell['variant_b_actions'].items()))
            out[policy][history] = cell
    return out


def count_against_reference(rows, roles, histories, table):
    """Relation of each proposal to the proposal under the planned role.  Not an outcome."""
    kinds = ('same', 'extra', 'missed', 'different')
    out = {}
    for policy in POLICIES:
        out[policy] = {}
        for history in histories:
            single = {q: table[policy][history][q] for q in P.PHASES}
            cell = {rule: {node: dict.fromkeys(kinds, 0) for node in NODES} for rule in ('rule_d', 'variant_b')}
            for row in rows:
                role = roles[row['node']][row['task'], row['version']]
                # the same time mask as in policy_check.py of Codex: a late answer keeps the configuration
                by_reference = P.rule_r(role, single)[0] if row['timely'] else P.KEEP
                d = P.rule_d(row['phases'], single, row['timely'])[0]
                b = P.rule_b(row['phases'], single, row['timely'])[0]
                cell['rule_d'][row['node']][P.classify(d, by_reference)] += 1
                cell['variant_b'][row['node']][P.classify(b, by_reference)] += 1
            out[policy][history] = cell
    return out


def example_proposals(sets, role, histories, table):
    """One operation: proposals for each named input under both policies and all histories."""
    out = {}
    for policy in POLICIES:
        out[policy] = {}
        for history in histories:
            single = {q: table[policy][history][q] for q in P.PHASES}
            cell = {}
            for name, (phases, timely) in sets.items():
                cell[name] = dict(phases=phases, timely=timely,
                                  codex=table[policy][history][set_key(phases)],
                                  rule_d=P.rule_d(phases, single, timely)[0],
                                  variant_b=P.rule_b(phases, single, timely)[0])
            cell['reference_role_not_available_to_controller'] = dict(role=role, variant_r=P.rule_r(role, single)[0])
            out[policy][history] = cell
    return out


def build():
    folder = paths.closed_loop_series(SERIES)
    if folder is None or not (folder / 'handoff.py').is_file():
        raise Unavailable('series intake33 is not available: set CV_MAIN_ROOT to a checkout of main '
                          'or bring this branch up to date with main')
    result = dict(schema='claude_validation.joint.intake33/1', message='03', series='closed_loop/' + SERIES,
                  evidence_kind=dict(stream_and_journals='recount_of_old_logs',
                                     proposals='model_on_recount_of_old_logs'),
                  executed_defensive_actions=0)

    # 1. the export of Codex, in his interpreter
    first, second = export_bytes(folder), export_bytes(folder)
    trace = export_trace(folder)
    rows = [json.loads(line) for line in first.splitlines()]
    result['handoff'] = dict(
        command='python -X utf8 -B -S handoff.py --jsonl (cwd = the series folder, separate process)',
        bytes=len(first), lines=first.count(b'\n'), sha256=sha256(first), sha256_expected=EXPECTED_SHA256,
        equals_message=sha256(first) == EXPECTED_SHA256, second_run_identical=first == second,
        traced_run_identical=trace['stdout_sha256'] == sha256(first),
        node_files_opened=trace['node_files_opened'], series_modules_loaded=trace['series_modules_loaded'],
        fields=sorted({key for row in rows for key in row}),
        rows_with_exactly_the_declared_fields=sum(tuple(sorted(row)) == STREAM_FIELDS for row in rows),
        rows_per_node=dict(sorted(Counter(row['node'] for row in rows).items())),
        profiles=dict(sorted(Counter(row['profile'] for row in rows).items())),
        deadlines_ns=dict(sorted(Counter(str(row['deadline_ns']) for row in rows).items())))

    # 2. phase sets of the stream
    sets = {'all_six': list(P.PHASES)}
    for row in rows:
        sets.setdefault(set_key(row['phases']), row['phases'])
    result['phase_sets'] = dict(
        rows=len(rows), rows_with_regular_role=sum(P.REGULAR in row['phases'] for row in rows),
        rows_timely=sum(row['timely'] for row in rows),
        rows_late_with_all_six=sum(not row['timely'] and set_key(row['phases']) == 'all_six' for row in rows),
        rows_timely_with_two_phases=sum(row['timely'] and len(row['phases']) == 2 for row in rows),
        by_node={node: dict(sorted(Counter(set_key(row['phases']) for row in rows if row['node'] == node).items()))
                 for node in NODES},
        versions=dict(sorted(Counter(str(row['version']) for row in rows).items())))

    # 5a. primary journals (needed before the probe: the sets of the boundary examples)
    operations = {}
    for node in NODES:
        operations.update(primary(folder, node))
    by_stream = {row['operation']: row for row in rows}
    examples = []
    for node, line, launch in BOUNDARY:
        launch_ops = [op for op in operations.values()
                      if (op['node'], op['received_line'], op['received_launch']) == (node, line, launch)]
        for op in sorted(launch_ops, key=lambda item: item['executor']):
            t = relative(op)
            deadline = by_stream[op['operation']]['deadline_ns']
            if t['applied'] < deadline <= t['written']:
                examples.append(op)
                sets.setdefault(set_key(op['ack']['answers']['checked']), op['ack']['answers']['checked'])

    # 3. proposals of Codex's policies, from his interpreter; rule D and variant B here
    probe_sets = [[q] for q in P.PHASES] + [phases for phases in sets.values() if len(phases) > 1]
    histories, table = proposals_table(folder.parent, probe_sets)
    result['choice'] = dict(
        command='choice.pick(policy, phases, history, 0) in a separate interpreter, cwd = closed_loop',
        seed=SEED, histories=histories,
        single_phase={p: {h: {q: table[p][h][q] for q in P.PHASES} for h in histories} for p in POLICIES},
        sets={p: {h: {k: table[p][h][k] for k in sorted(sets) if '+' in k or k == 'all_six'} for h in histories}
              for p in POLICIES})
    result['proposals'] = count_proposals(rows, histories, table)

    # 4. identifiers: is there any common history with the recorded series?
    mine = {key: {row[key] for row in rows} for key in ('session', 'task', 'operation')}
    shared = dict(stream=dict(rows=len(rows), **{key: len(values) for key, values in mine.items()},
                              epoch=len({row['epoch'] for row in rows}),
                              identifier_lengths=sorted({len(v) for values in mine.values() for v in values})),
                  recorded={})
    for name in RECORDED:
        other = recorded_identifiers(name)
        if other is None:
            shared['recorded'][name] = None
            continue
        shared['recorded'][name] = dict(
            rows_of_issued=other['rows'], **{key: len(values) for key, values in other['ids'].items()},
            identifier_lengths=sorted({len(v) for values in other['ids'].values() for v in values}),
            common={key: len(mine[key] & other['ids'][key]) for key in mine},
            common_any_identifier=len(set().union(*mine.values()) & set().union(*other['ids'].values())),
            answer_fields=other['answer_fields'], answers_by_recorded_history=other['histories'],
            answers_by_phase_set=other['phase_sets'],
            answers_with_regular_role_and_one_more_phase=sum(
                n for key, n in other['phase_sets'].items() if key.startswith('q0+')),
            answer_fields_absent_from_stream=sorted(set(other['answer_fields']) - set(STREAM_FIELDS)))
    result['identifiers'] = shared

    # 5b. the deadline boundary on the primary journals
    deadline = dict(by_node={}, stream_rows_joined_by_operation=0, stream_at_use_equals_applied=0,
                    stream_received_equals_accepted=0, stream_issued_equals_issued=0,
                    stream_phases_equal_receipt_open=0, stream_timely_equals_use_before_deadline=0)
    for op in operations.values():
        row = by_stream.get(op['operation'])
        if row is None or (row['node'], row['session'], row['task'], row['version']) != (
                op['node'], op['session'], op['task'], op['version']):
            continue
        t = relative(op)
        deadline['stream_rows_joined_by_operation'] += 1
        deadline['stream_at_use_equals_applied'] += row['at_use_ns'] == t['applied']
        deadline['stream_received_equals_accepted'] += row['received_ns'] == t['accepted']
        deadline['stream_issued_equals_issued'] += row['issued_ns'] == t['issued']
        deadline['stream_phases_equal_receipt_open'] += row['phases'] == op['ack']['answers']['open']
        deadline['stream_timely_equals_use_before_deadline'] += row['timely'] == (t['applied'] < row['deadline_ns'])
    for node in NODES:
        ops = [op for op in operations.values() if op['node'] == node]
        limit = {by_stream[op['operation']]['deadline_ns'] for op in ops}
        if len(limit) != 1:
            raise ValueError('several deadlines')
        limit = limit.pop()
        times = [relative(op) for op in ops]
        late = sorted((op for op in ops if relative(op)['applied'] >= limit),
                      key=lambda item: (item['received_line'], item['received_launch'], item['executor']))
        deadline['by_node'][node] = dict(
            operations=len(ops), deadline_ns=limit,
            received_line_equals_issued_line=sum(op['received_line'] == op['issued_line'] for op in ops),
            tick_at_or_after_deadline=sum(t['tick'] >= limit for t in times),
            issued_at_or_after_deadline=sum(t['issued'] >= limit for t in times),
            check_at_or_after_deadline=sum(t['checked'] >= limit for t in times),
            late_at_use=sum(t['applied'] >= limit for t in times),
            written_at_or_after_deadline=sum(t['written'] >= limit for t in times),
            use_in_time_but_written_late=sum(t['applied'] < limit <= t['written'] for t in times),
            check_in_time_but_use_late=sum(t['checked'] < limit <= t['applied'] for t in times),
            receipt_open_is_all_six=sum(set(op['ack']['answers']['open']) == set(P.PHASES) for op in ops),
            open_reply_reasons=dict(sorted(Counter(op['replies']['open'][1] for op in ops).items())),
            open_reply_without_expiry=sum(op['replies']['open'][2] is None for op in ops),
            calc_ns=dict(twice_median=twice_median([t['issued'] - t['tick'] for t in times]),
                         max=max(t['issued'] - t['tick'] for t in times)),
            issue_ns=dict(twice_median=twice_median([t['issued'] for t in times]), max=max(t['issued'] for t in times)),
            use_ns=dict(twice_median=twice_median([t['applied'] for t in times]), max=max(t['applied'] for t in times)),
            write_ns=dict(twice_median=twice_median([t['written'] for t in times]), max=max(t['written'] for t in times)),
            # the deadline test at the consumer does not bound the end of the write that follows it
            check_to_written_ns=dict(min=min(t['written'] - t['checked'] for t in times),
                                     twice_median=twice_median([t['written'] - t['checked'] for t in times]),
                                     max=max(t['written'] - t['checked'] for t in times)),
            late_operations=[dict(received_line=op['received_line'], launch=op['received_launch'],
                                  executor=op['executor'], operation=op['operation'],
                                  **{k: relative(op)[k] for k in ('tick', 'issued') + ACK_STAMPS})
                             for op in late])
    result['deadline'] = deadline

    # 6. reference role: labelled, never an input of a decision
    roles, readbacks = {}, {}
    for node in NODES:
        roles[node], readbacks[node] = plan_roles(folder, node)
    reference = dict(label=NOT_FOR_CONTROLLER, joined_by='(task, version) of the plan table in result.sqlite',
                     time_mask='a late answer keeps the configuration under the reference role as well',
                     roles_by_node={node: dict(sorted(Counter(roles[node][row['task'], row['version']]
                                                             for row in rows if row['node'] == node).items()))
                                    for node in NODES},
                     reference_role_inside_the_set=sum(roles[row['node']][row['task'], row['version']] in row['phases']
                                                       for row in rows),
                     against_reference=count_against_reference(rows, roles, histories, table))
    hint = {}
    for node in NODES:
        tasks = {}
        for row in rows:
            if row['node'] == node:
                tasks.setdefault(row['task'], {})[row['version']] = row
        cell = dict(tasks=len(tasks), both_timely=0, set_changed=0, set_kept=0,
                    set_changed_and_both_regular=0, set_kept_and_both_regular=0, both_regular=0)
        for task, pair in tasks.items():
            regular = all(roles[node][task, v] == P.REGULAR for v in (1, 2))
            cell['both_regular'] += regular
            if not (pair[1]['timely'] and pair[2]['timely']):
                continue
            cell['both_timely'] += 1
            changed = pair[1]['phases'] != pair[2]['phases']
            cell['set_changed' if changed else 'set_kept'] += 1
            cell['set_changed_and_both_regular' if changed else 'set_kept_and_both_regular'] += regular
        hint[node] = cell
    reference['repeat_operation_hint_visible_in_stream'] = hint
    result['reference_role_not_available_to_controller'] = reference

    # 5c. the two boundary operations of the message
    result['boundary_examples'] = []
    for op in examples:
        row = by_stream[op['operation']]
        role = roles[op['node']][op['task'], op['version']]
        readback = readbacks[op['node']].get(op['operation'])
        inputs = dict(
            available_at_use_open=(row['phases'], row['timely']),
            open_if_the_write_had_to_meet_the_deadline=(list(P.PHASES), False),
            experimental_variant_checked_uses_the_teaching_hint=(op['ack']['answers']['checked'], True))
        result['boundary_examples'].append(dict(
            node=op['node'], received_line=op['received_line'], issued_line=op['issued_line'],
            launch=op['received_launch'], executor=op['executor'], session=op['session'], task=op['task'],
            operation=op['operation'], deadline_ns=row['deadline_ns'], relative_ns=relative(op),
            receipt_answers=op['ack']['answers'],
            issued_replies={name: dict(phases=reply[0], reason=reply[1],
                                       expiry_ns=None if reply[2] is None else reply[2] - op['begin'])
                            for name, reply in sorted(op['replies'].items())},
            stream_row=dict(phases=row['phases'], timely=row['timely'], issued_ns=row['issued_ns'],
                            received_ns=row['received_ns'], at_use_ns=row['at_use_ns']),
            margin_use_ns=row['deadline_ns'] - relative(op)['applied'],
            overrun_write_ns=relative(op)['written'] - row['deadline_ns'],
            final_cell_readback=None if readback is None else dict(
                slot=readback['slot'], after_begin_ns=readback['stamp'] - op['begin']),
            reference_role_not_available_to_controller=role,
            checked_is_single_and_equals_reference=op['ack']['answers']['checked'] == [role],
            proposals=example_proposals(inputs, role, histories, table)))
    return result


def summary(result):
    h = result['handoff']
    yield f"handoff: {h['lines']} lines, {h['bytes']} bytes, sha256 {h['sha256']}"
    yield f"  equals message 03: {h['equals_message']}; second run identical: {h['second_run_identical']}"
    yield f"  node files opened by the export: {h['node_files_opened']}"
    for node, sets in result['phase_sets']['by_node'].items():
        yield f"sets {node}: {sets}"
    n = result['phase_sets']['rows']
    for policy, by_history in result['proposals'].items():
        for history, cell in by_history.items():
            yield (f"{policy:8} {history:16} codex a0 {cell['codex_keep']}/{n}  D a0 {cell['rule_d_keep']}/{n}  "
                   f"B changes {cell['variant_b_changed_rows']}/{n}  B actions {cell['variant_b_actions']}")
    for name, cell in result['identifiers']['recorded'].items():
        yield f"common identifiers with {name}: {'series not available' if cell is None else cell['common']}"
    for node, cell in result['deadline']['by_node'].items():
        yield (f"deadline {node}: late at use {cell['late_at_use']}/{cell['operations']}, "
               f"use in time but written late {cell['use_in_time_but_written_late']}/{cell['operations']}, "
               f"written late {cell['written_at_or_after_deadline']}/{cell['operations']}")
    for item in result['boundary_examples']:
        t = item['relative_ns']
        yield (f"line {item['received_line']} launch {item['launch']} executor {item['executor']}: "
               f"checked {t['checked']} applied {t['applied']} written {t['written']}; "
               f"checked={item['receipt_answers']['checked']} open={item['receipt_answers']['open']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--write', action='store_true', help='write intake33_check.json next to this file')
    args = parser.parse_args()
    try:
        result = build()
    except Unavailable as reason:
        print(reason)
        return 2
    for line in summary(result):
        print(line)
    if args.write:
        with open(HERE / 'intake33_check.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
        print('written', (HERE / 'intake33_check.json').name)
    return 0


if __name__ == '__main__':
    sys.exit(main())
