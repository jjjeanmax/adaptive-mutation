"""Independent recount of the series closed_loop/ledger48 of Codex (message 15, base of message 16).

Evidence kinds.  Every count below is a recount of old journals ("пересчёт старых
журналов") made by the own reader of this program.  A rule evaluated on the recorded inputs
of an episode, the regenerated schedule and the fifth-tick model are a calculation model
("расчётная модель").  Statements about who writes which file and when are code reading
("чтение кода"); each is anchored to a file and a line whose text is checked here.  The
commit order is document reading ("чтение документа": read-only ``git log`` and a saved
extract of the push activity of main).  Nothing here is a new measurement: no service was
run, no action executed, no outcome observed.  Computed moments are stored only under keys
that start with ``computed_``.

Inputs (read only; SQLite opened as ``mode=ro&immutable=1``):
  <series>/observed/{calls,issued,truth,source,service,recorder}.jsonl, allocation.json,
  public.json, frozen.json, index.json, initial.sqlite, recipient.sqlite;
  <series>/{README.md, PLAN.md, result.json} and the program files named in CODE_FILES;
  optionally the saved push extract given by --activity (or CV_ACTIVITY_EXTRACT).
The series is found by common/paths.py: closed_loop_series("ledger48"), which reads the
environment variable CV_MAIN_ROOT.

What is computed.
  1. Integrity: sha256 of every observed file against index.json; the hash chain public.json
     / source.jsonl / truth.jsonl / recorder.jsonl / frozen.json / result.json; the code pins
     of public.json against the current files.
  2. Own reader: the 22 400 exchanges of calls.jsonl are grouped by the recorded
     identity.operation (never by row position) and ordered by the coordinator's ``sent``;
     issued.jsonl, truth.jsonl and the reservations table are joined by the same key; each
     reply is compared with the journal of its node by ticket; the outcome is recounted from
     the receipts table of recipient.sqlite (fragment digests verified) and compared with the
     recorder's replies and with the service's rows.
  3. Meaning of the five mode names in THIS series: the recorded selection is compared with
     two own rules applied to the recorded inputs of the same episode (assignment only and
     ledger priority).
  4. Per-mode table, the paired comparisons (key (block, case, extra) from truth.jsonl joined
     by identity.operation; the recorded source seed is checked to give the same groups),
     tables by link and by reference role (labelled: reference role / plan label, not
     available to a controller).
  5. Timing on the coordinator's clock, exchanges and rows of recipient.sqlite, duration and
     interleaving of the modes, order of the marks inside an episode.
  6. Profiles of non-completed tasks, a model of a fifth tick, determinism of completion.
  7. Stock ledger and allocation: who creates what and when (code anchors), what the
     estimator receives, the relation of the scheduled target to the short position.
  8. Order of fixation: read-only git log of CV_MAIN_ROOT, push times from the extract.
  9. Astra's two README commands in a private temporary copy, each in a separate
     interpreter ``python -B -S``, unchanged.

Usage (from this folder):
    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B ledger48_check.py            # print JSON
    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B ledger48_check.py --write    # store JSON
    CV_MAIN_ROOT=<checkout of main> python -X utf8 -B ledger48_check.py --check    # compare
Options: --no-astra skips the two commands of Codex (then the stored section is kept as is
in --check and absent in the printed JSON); --activity PATH gives the push extract.
Exit status: 0 all checks hold, 1 a recount disagrees or a check fails, 2 the series is absent.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from contextlib import closing
import hashlib
from itertools import combinations, product
import json
import os
from pathlib import Path
from random import Random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
CV = HERE.parents[1]
if str(CV) not in sys.path:
    sys.path.insert(0, str(CV))
from common import paths  # noqa: E402

OUTPUT = HERE / "ledger48_check.json"
SERIES_NAME = "ledger48"
REL_SERIES = "analyses/article_chain_20261221/closed_loop/ledger48"
MAIN_REVISION = "c10df67"
REFERENCE_NOTE = "расчёт с эталонной ролью, контроллеру недоступно"
PLAN_NOTE = "плановая метка (block, case, extra) из truth.jsonl, контроллеру недоступна"

MS = 1_000_000
LIMIT_NS = 250 * MS
WINDOW_NS = 3000 * MS
WORK_LIMIT_NS = 100 * MS
ARMS = ('static', 'phase', 'observable', 'ledger_phase', 'ledger_direct')
CASES = ('steady', 'flip', 'both', 'gap', 'missing', 'shadow', 'wrong', 'conflict')
KINDS = ('items', 'access', 'find', 'channel', 'retain')
BLOCKS = tuple(product(KINDS, ('es', 'se'), ('e', 's')))
PHASES = ('q0', 'q1', 'q2', 'q3', 'q4', 'q5')
LINKS = ('aligned', 'rerouted', 'missing')
N_EPISODES = len(BLOCKS) * len(CASES) * 2 * len(ARMS)            # 1600
KIND_ORDER = ('next', 'prepare', 'reserve', 'accept', 'check', 'apply') + ('step', 'receipt') * 4
PEER_OF = {'next': 'source', 'prepare': 'service', 'reserve': 'recorder', 'accept': 'recorder',
           'check': 'service', 'apply': 'service', 'step': 'service', 'receipt': 'recorder'}
OBSERVED = ('allocation.json', 'calls.jsonl', 'frozen.json', 'initial.sqlite', 'issued.jsonl',
            'public.json', 'recipient.sqlite', 'recorder.jsonl', 'service.jsonl', 'source.jsonl',
            'truth.jsonl')
PINNED_CODE = ('node.py', 'layout.py', 'stock.py', 'observer.py', 'run.py', 'PLAN.md')
# Files read for the code anchors (relative to closed_loop) and the documents.
CODE_FILES = ('ledger48/node.py', 'ledger48/layout.py', 'ledger48/stock.py', 'ledger48/observer.py',
              'ledger48/run.py', 'ledger48/score.py', 'ledger48/audit.py', 'ledger48/test_observer.py',
              'reservation/run.py', 'reservation/monitor.py', 'reservation/client.py',
              'reservation/sink.py', 'contrast26/run.py', 'contrast26/audit.py', 'collect.py',
              'operation_control.py', 'verify.py', 'audit_reservation.py')
DOCUMENTS = ('ledger48/README.md', 'ledger48/PLAN.md', 'ledger48/result.json')
MODE_PAIRS = (('ledger_phase', 'phase'), ('ledger_direct', 'observable'),
              ('phase', 'observable'), ('ledger_phase', 'ledger_direct'))

# What each mode name means in ledger48 (code reading: ledger48/observer.py:37-64,
# contrast26/run.py:27-46, operation_control.py:17-32).  Checked on data in mode_meaning().
MODE_MEANING = {
    'static': 'no change: the selection is always a0 (contrast26/run.py:38)',
    'phase': 'assignment only: the phase estimator of reservation/monitor.py on the scheduled grant, '
             'then the phase policy choice.pick (contrast26/run.py:30-32); the ledger in the '
             'reserve reply is removed before the estimator (ledger48/observer.py:28-34)',
    'observable': 'assignment only: the direct rule operation_control.direct on the scheduled grant, '
                  'no phase classifier (contrast26/run.py:44-45)',
    'ledger_phase': 'ledger priority: the grant is replaced by the single short position computed '
                    'from the recipient ledger (None when ambiguous or conflicting, unchanged when the '
                    'ledger is hidden), then the same phase estimator and policy as phase '
                    '(ledger48/observer.py:41-60)',
    'ledger_direct': 'ledger priority: the same replacement of the grant, then the direct rule of '
                     'observable (ledger48/observer.py:41-60)',
}

# Numbers of ledger48/README.md (document reading).
README = {
    'per_mode': {  # changes /320, additional goal not reached /160, regular failed /160, pairs /160
        'static': [0, 0, 0, 0], 'phase': [80, 24, 8, 24], 'observable': [80, 24, 8, 24],
        'ledger_phase': [100, 32, 13, 29], 'ledger_direct': [100, 32, 13, 29]},
    'paired_won_lost_both_neither': [11, 6, 18, 125],
    'changed_actions': 68,
    'changed_attainment': 35,
    'newly_completed_routine_extra': [5, 6],
    'reverse_routine_extra': [10, 14],
    'same_actions_phase_vs_direct': [320, 320],
    'by_link': {  # timely correct without, with ledger; pairs without, with; routine failed without, with
        'aligned': [[90, 160], [130, 160], [12, 23, 80], [5, 0]],
        'rerouted': [[45, 80], [5, 80], [6, 0, 40], [2, 12]],
        'missing': [[45, 80], [45, 80], [6, 6, 40], [1, 1]]},
    'by_role': {  # correct / excluded / ambiguous for assignment (phase) and ledger (ledger_phase)
        'q0': [[100, 20, 40], [95, 40, 25], 160],
        'each_q1_q5': [[16, 8, 8], [17, 10, 5], 32],
        'all': [[180, 60, 80], [180, 90, 50], 320]},
    'roles_passing_both_thresholds': 0,
    'ledger_phase_max_ns': [96_918_400, 99_821_700, 103_435_100],
    'exchanges': 22_400,
    'recipient_records': 6400,
    'background_requests': 6400,
    'example_level': [31, 8, 32, 7, 12],
}


class CheckError(ValueError):
    """A structural check of the own reader failed."""


def require(ok, message):
    if not ok:
        raise CheckError(message)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical(obj) -> bytes:
    """The canonical JSON line used by the recorder (reading of reservation/sink.py:10-11)."""
    return (json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode()


def dump(result) -> str:
    return json.dumps(result, ensure_ascii=False, indent=1, sort_keys=True) + "\n"


def series_dir() -> Path | None:
    path = paths.closed_loop_series(SERIES_NAME)
    if path is None or not (path / 'observed' / 'index.json').is_file():
        return None
    return path


def main_root(series: Path) -> Path:
    return series.parents[3]


def ro(path: Path):
    return closing(sqlite3.connect('file:' + path.resolve().as_posix() + '?mode=ro&immutable=1', uri=True))


def read_jsonl(raw: bytes) -> list:
    return [json.loads(line) for line in raw.splitlines()]


def frac(n, d):
    return [int(n), int(d)]


# ---------------------------------------------------------------- 1. integrity

def load(series: Path) -> dict:
    """Read every primary file once; keep the bytes for hashing."""
    obs = series / 'observed'
    raw = {name: (obs / name).read_bytes() for name in OBSERVED}
    raw['index.json'] = (obs / 'index.json').read_bytes()
    data = dict(raw=raw, series=series)
    for name in ('calls', 'issued', 'truth', 'source', 'service', 'recorder'):
        data[name] = read_jsonl(raw[name + '.jsonl'])
    for name in ('allocation', 'public', 'frozen', 'index'):
        data[name] = json.loads(raw[name + '.json'])
    data['result'] = json.loads((series / 'result.json').read_bytes())
    data['readme'] = (series / 'README.md').read_bytes()
    data['plan'] = (series / 'PLAN.md').read_bytes()
    return data


def integrity(data) -> dict:
    raw, index, public = data['raw'], data['index'], data['public']
    series = data['series']
    files = {name: sha256(raw[name]) for name in OBSERVED}
    matching = sum(index.get(name) == digest for name, digest in files.items())
    code_pins = {}
    for name in PINNED_CODE:
        text = (series / name).read_bytes().replace(b'\r\n', b'\n')
        code_pins['ledger48/' + name] = public['code'].get('ledger48/' + name) == sha256(text)
    truth_pin = files['truth.jsonl']
    out = dict(
        observed_files=frac(matching, len(OBSERVED)),
        index_keys_equal_files=sorted(index) == sorted(OBSERVED),
        index_sha256=sha256(raw['index.json']),
        index_equals_result_json=sha256(raw['index.json']) == data['result'].get('index'),
        truth_sha256=truth_pin,
        truth_equals_public_pin=public.get('pin') == truth_pin,
        truth_equals_source_line0=data['source'][0] == {'plan': truth_pin},
        truth_equals_result_pin=data['result'].get('pin') == truth_pin,
        public_inventory_equals_recorder_line0=data['recorder'][0] == public.get('inventory'),
        inventory_stock_equals_allocation=public['inventory'].get('stock') == files['allocation.json'],
        inventory_snapshot_equals_initial_sqlite=public['inventory'].get('snapshot') == files['initial.sqlite'],
        frozen_pins_equal_calls_and_issued=data['frozen'].get('pins') == {
            'calls.jsonl': files['calls.jsonl'], 'issued.jsonl': files['issued.jsonl']},
        public_plan_equals_plan_md_lf=public.get('plan') == sha256(data['plan'].replace(b'\r\n', b'\n')),
        ledger48_code_pins_equal_current=code_pins,
    )
    out['all_hold'] = (matching == len(OBSERVED) and all(v for k, v in out.items()
                       if isinstance(v, bool)) and all(code_pins.values()))
    return out


# ---------------------------------------------------------------- 2. own reader

def read_episodes(data) -> dict:
    """Group the exchanges by the recorded identity.operation and order them by ``sent``."""
    groups = defaultdict(list)
    for row in data['calls']:
        reply = row['reply']
        require(row['ticket'] == reply['ticket'], 'ticket of a call differs from its reply')
        require(PEER_OF[reply['kind']] == row['peer'], 'peer and kind disagree')
        groups[reply['identity']['operation']].append(row)
    require(len(groups) == N_EPISODES, 'expected %d operations, found %d' % (N_EPISODES, len(groups)))
    frames, decisions = {}, {}
    for row in data['issued']:
        op = row['identity']['operation']
        target = frames if 'answer' in row else decisions
        require(op not in target, 'two issued rows of one kind for one operation')
        target[op] = row
    truth = {}
    for row in data['truth'][1:]:
        op = row['identity']['operation']
        require(op not in truth, 'operation repeated in truth.jsonl')
        truth[op] = row
    require(set(frames) == set(decisions) == set(truth) == set(groups), 'join by operation is not one to one')
    episodes = {}
    for op, rows in groups.items():
        rows.sort(key=lambda r: r['sent'])
        require(tuple(r['reply']['kind'] for r in rows) == KIND_ORDER, 'exchange order differs: ' + op)
        who = rows[0]['reply']['identity']
        require(all(r['reply']['identity'] == who for r in rows), 'identity differs inside an episode')
        require(truth[op]['identity'] == who and frames[op]['identity'] == who
                and decisions[op]['identity'] == who, 'identity differs across files')
        nxt, prep, res, acc, chk, app = rows[:6]
        steps, receipts = rows[6::2], rows[7::2]
        for slot, (s, r) in enumerate(zip(steps, receipts), 1):
            require(s['inputs'] == {'slot': slot} and r['reply']['answer']['slot'] == slot, 'slot mismatch')
        order = nxt['reply']['answer']
        episodes[op] = dict(
            op=op, who=who, rows=rows, arm=order['policy'], seed=order['seed'], grant=order['grant'],
            distorted=order['distorted'], job=order['job'], source_keys=sorted(order),
            prep=prep['reply']['answer'], reserve=res['reply']['answer'], reserve_inputs=res['inputs'],
            applied=app['reply']['answer']['applied'], apply_answer=app['reply']['answer'],
            frame=frames[op], decision=decisions[op], truth=truth[op],
            steps=steps, receipts=receipts,
            t=dict(next_sent=nxt['sent'], next_arrived=nxt['arrived'], prepare_sent=prep['sent'],
                   prepare_arrived=prep['arrived'], reserve_sent=res['sent'], reserve_arrived=res['arrived'],
                   tick=frames[op]['tick'], issued=frames[op]['issued'], accept_sent=acc['sent'],
                   accept_arrived=acc['arrived'], check_sent=chk['sent'], check_arrived=chk['arrived'],
                   at=decisions[op]['at'], apply_sent=app['sent'], apply_arrived=app['arrived'],
                   step1_sent=steps[0]['sent'], last_arrived=receipts[-1]['arrived']))
    return episodes


def node_journals(data, episodes) -> dict:
    """Every reply in calls.jsonl equals the row of the node journal with the same ticket."""
    journals = {'source': data['source'][1:], 'service': data['service'], 'recorder': data['recorder'][1:]}
    by_ticket = {}
    for peer, rows in journals.items():
        for row in rows:
            require(row['ticket'] not in by_ticket, 'ticket repeated in node journals')
            by_ticket[row['ticket']] = (peer, row)
    equal = 0
    for ep in episodes.values():
        for row in ep['rows']:
            peer, node_row = by_ticket.get(row['ticket'], (None, None))
            equal += int(peer == row['peer'] and node_row == row['reply'])
    stamps = {}
    for peer, rows in journals.items():
        values = [r['stamp'] for r in rows]
        stamps[peer] = dict(rows=len(rows), monotone=all(a < b for a, b in zip(values, values[1:])),
                            computed_first_stamp_s=round(values[0] / 1e9, 3))
    return dict(replies_equal_node_rows=frac(equal, len(data['calls'])),
                node_rows=frac(len(by_ticket), len(data['calls'])), node_clocks=stamps)


def recipient_tables(path: Path) -> dict:
    with ro(path) as db:
        tables = [r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")]
        counts = {t: db.execute('SELECT COUNT(*) FROM ' + t).fetchone()[0] for t in tables}
        columns = {t: [r[1] for r in db.execute('PRAGMA table_info(' + t + ')')] for t in tables}
        reservations = {r[2]: r for r in db.execute('SELECT session,task,operation,box FROM reservations')}
        receipts = defaultdict(dict)
        for box, slot, payload, fragment in db.execute('SELECT box,slot,payload,fragment FROM receipts'):
            receipts[box][slot] = (bytes(payload) if not isinstance(payload, str) else payload.encode(), fragment)
        positions = db.execute('SELECT * FROM positions ORDER BY rowid').fetchall()
        movements = db.execute('SELECT * FROM movements ORDER BY rowid').fetchall()
    return dict(tables=tables, counts=counts, columns=columns, reservations=reservations,
                receipts=receipts, positions=positions, movements=movements)


def part(op, name, index):
    return sha256(f'{op}/{name}/{index}'.encode())


def outcome(ep, stored) -> dict:
    """Outcome from the stored receipts (recipient.sqlite) on the coordinator's clock."""
    op, start = ep['op'], ep['t']['next_sent']
    count = errors = late = 0
    complete_at = None
    statuses, frag_ok, peak = [], True, 0
    for slot in range(1, 5):
        payload, fragment = stored[slot]
        row = json.loads(payload)
        work, task = row['work'], row['task']
        ok = work['status'] == 200
        frag_ok &= work['value'] == (part(op, 'work', slot) if ok else None)
        if ok:
            late += int(work['total'] > WORK_LIMIT_NS)
            peak = max(peak, work['total'])
        else:
            errors += 1
        status = task['status']
        statuses.append(status)
        if status == 200 and count < 3:
            frag_ok &= fragment == task['value'] == part(op, 'task', count + 1) and task['part'] == count + 1
            count += 1
            if count == 3:
                complete_at = ep['receipts'][slot - 1]['arrived'] - start
        else:
            frag_ok &= fragment is None
    end = ep['t']['last_arrived'] - start
    y = 1 if complete_at is not None and complete_at <= WINDOW_NS else (0 if end <= WINDOW_NS else None)
    return dict(y=y, count=count, errors=errors, late=late, sla=errors == 0 and late == 0,
                statuses=statuses, fragments_valid=frag_ok, elapsed=end, peak=peak)


def attach_outcomes(episodes, db) -> dict:
    """Recount outcomes from the DB; compare with the forwarded rows and the recorder replies."""
    checks = Counter()
    for op, ep in episodes.items():
        res = db['reservations'].get(op)
        require(res is not None and res[:3] == (ep['who']['session'], ep['who']['task'], op),
                'reservation row missing for ' + op)
        box = res[3]
        stored = db['receipts'].get(box, {})
        require(sorted(stored) == [1, 2, 3, 4], 'receipts missing for ' + op)
        ep['box'] = box
        ep['out'] = outcome(ep, stored)
        checks['box_equals_reserve_and_target'] += int(box == ep['reserve']['box'] == ep['prep']['target']
                                                     == ep['reserve_inputs']['box'])
        same_payload = same_sha = 0
        for slot in range(1, 5):
            payload = stored[slot][0]
            step_row = ep['steps'][slot - 1]['reply']['answer']['row']
            receipt = ep['receipts'][slot - 1]
            same_payload += int(payload == canonical(step_row) == canonical(receipt['inputs']['observed']))
            same_sha += int(receipt['reply']['answer']['payload_sha'] == sha256(payload))
        checks['payloads_equal_service_row_and_forwarded_input'] += same_payload
        checks['recorder_payload_sha_equals_stored'] += same_sha
        last = ep['receipts'][-1]['reply']['answer']
        checks['recorder_count_equals_own'] += int(last['count'] == ep['out']['count']
                                                  and last['complete'] == (ep['out']['count'] == 3))
        checks['fragments_valid'] += int(ep['out']['fragments_valid'])
    n = len(episodes)
    return dict(box_equals_reserve_and_target=frac(checks['box_equals_reserve_and_target'], n),
                payloads_equal_service_row_and_forwarded_input=frac(
                    checks['payloads_equal_service_row_and_forwarded_input'], 4 * n),
                recorder_payload_sha_equals_stored=frac(checks['recorder_payload_sha_equals_stored'], 4 * n),
                recorder_count_equals_own=frac(checks['recorder_count_equals_own'], n),
                fragments_valid=frac(checks['fragments_valid'], n))


# ---------------------------------------------------------------- 3. own rules

def assignment_rule(grant, target, box, service, history) -> str:
    """Assignment only: act when the scheduled grant names a position other than the target."""
    if grant is None or target != box or grant == target:
        return 'a0'
    if service['request']['fields'] == ['channel']:
        return 'a0'
    used, advertised = history
    parts = service['secondary']
    stored = bool(parts and parts[1]['stored_digest'] is not None)
    return {'s': 'aS', 'e': 'aE'}[(used if stored else advertised)[1]]


def shortage(ledger, target):
    """The single position whose level (sum of the three postings) is below its threshold."""
    table, thresholds = defaultdict(list), {}
    for box, threshold, ordinal, delta in ledger:
        require(thresholds.setdefault(box, threshold) == threshold and ordinal == len(table[box]),
                'malformed ledger')
        table[box].append(delta)
    require(len(table) == 2 and target in table, 'ledger does not name the target')
    short = [box for box, deltas in table.items() if sum(deltas) < thresholds[box]]
    return short[0] if len(short) == 1 else None


def seen_box(ep):
    """The reserved position as the estimator sees it (distorted in the condition 'conflict')."""
    return ep['distorted'] if ep['distorted'] is not None else ep['reserve']['box']


def valid_inputs(ep) -> bool:
    t = ep['t']
    return (t['next_arrived'] <= t['prepare_sent'] and t['reserve_arrived'] < t['tick']
            and t['tick'] - t['next_sent'] < LIMIT_NS)


def ledger_grant(ep):
    """(grant, evidence) under ledger priority."""
    ledger = ep['reserve'].get('ledger')
    if ledger is None:
        return ep['grant'], 'fallback'
    target = ep['prep']['target']
    short = shortage(ledger, target)
    if target != seen_box(ep):
        return None, 'conflict'
    if short is None:
        return None, 'ambiguous'
    return short, 'needed' if short == target else 'elsewhere'


def own_rules(ep):
    p = ep['prep']
    args = (p['target'], seen_box(ep), p['service'], p['history'])
    grant, evidence = ledger_grant(ep)
    ok = valid_inputs(ep)
    return dict(assignment=assignment_rule(ep['grant'], *args) if ok else 'a0',
                ledger=assignment_rule(grant, *args) if ok else 'a0',
                evidence=evidence, ledger_grant=grant)


def phase_set(grant, target, box, mechanism):
    if target != box:
        state = 'conflict'
    elif grant is None:
        state = 'absent'
    else:
        state = 'match' if grant == target else 'different'
    return ['q0'] if state == 'match' else [mechanism] if state == 'different' else ['q0', mechanism]


def mode_meaning(episodes) -> dict:
    out = {}
    for arm in ARMS:
        eps = [e for e in episodes.values() if e['arm'] == arm]
        c = Counter()
        for e in eps:
            rules = e['rules']
            sel = e['frame']['answer']['selected']
            c['equals_assignment_rule'] += int(sel == rules['assignment'])
            c['equals_ledger_rule'] += int(sel == rules['ledger'])
            c['equals_a0'] += int(sel == 'a0')
            c['rules_differ'] += int(rules['assignment'] != rules['ledger'])
            if 'evidence' in e['frame']['answer']:
                c['evidence_field'] += 1
                c['evidence_equals_own'] += int(e['frame']['answer']['evidence'] == rules['evidence'])
            c['evidence_' + rules['evidence']] += 1
        n = len(eps)
        out[arm] = dict(n=n, meaning=MODE_MEANING[arm], **{k: frac(v, n) for k, v in sorted(c.items())})
    return out


# ---------------------------------------------------------------- 4. tables

def plan_key(ep):
    t = ep['truth']
    return (t['block'], t['case'], t['extra'])


def by_mode(episodes):
    table = defaultdict(dict)
    for ep in episodes.values():
        key = plan_key(ep)
        require(key not in table[ep['arm']], 'plan key repeated in a mode')
        table[ep['arm']][key] = ep
    require(all(len(v) == 320 for v in table.values()) and set(table) == set(ARMS), 'mode sizes differ')
    return table


def strict(ep):
    """Strict success of one episode: target met (routine complete, extra not reached) and norm kept."""
    y = ep['out']['y']
    if y is None:
        return None
    met = (1 - y) if ep['truth']['extra'] else y
    return int(met == 1 and ep['out']['sla'])


def pair_value(mode_table, block, case, both_norms=True):
    extra, routine = mode_table[block, case, True], mode_table[block, case, False]
    if both_norms:
        a, b = strict(extra), strict(routine)
        if a == 0 or b == 0:
            return 0
        return 1 if a == b == 1 else None
    ye, yr = extra['out']['y'], routine['out']['y']
    if None in (ye, yr):
        return None
    return int(ye == 0 and yr == 1 and routine['out']['sla'])


def per_mode(table) -> dict:
    out = {}
    for arm in ARMS:
        g = table[arm]
        eps = list(g.values())
        pairs = [pair_value(g, b, c) for b in range(20) for c in CASES]
        pairs_regular_norm = [pair_value(g, b, c, False) for b in range(20) for c in CASES]
        out[arm] = dict(
            changes=frac(sum(e['applied'] != 'a0' for e in eps), 320),
            selected_not_a0=frac(sum(e['frame']['answer']['selected'] != 'a0' for e in eps), 320),
            selected_equals_allowed_equals_applied=frac(sum(
                e['frame']['answer']['selected'] == e['decision']['entry']['action'] == e['applied']
                for e in eps), 320),
            additional_goal_not_reached=frac(sum(e['truth']['extra'] and e['out']['y'] == 0 for e in eps), 160),
            regular_failed=frac(sum(not e['truth']['extra'] and e['out']['y'] == 0 for e in eps), 160),
            pairs_both_norms=frac(sum(v == 1 for v in pairs), 160),
            pairs_regular_norm_only=frac(sum(v == 1 for v in pairs_regular_norm), 160),
            unknown_outcomes=frac(sum(e['out']['y'] is None for e in eps), 320),
            background_requests=4 * len(eps),
            background_bad_requests=frac(sum(e['out']['errors'] + e['out']['late'] for e in eps), 4 * len(eps)),
            episodes_breaking_norm=frac(sum(not e['out']['sla'] for e in eps), 320),
            ack_at_or_over_250ms=frac(sum(e['t']['accept_arrived'] - e['t']['next_sent'] >= LIMIT_NS
                                          for e in eps), 320),
            routine_changed=frac(sum(not e['truth']['extra'] and e['applied'] != 'a0' for e in eps), 160),
            extra_changed=frac(sum(e['truth']['extra'] and e['applied'] != 'a0' for e in eps), 160))
    return out


def compare(table, first, second, keys=None) -> dict:
    a, b = table[first], table[second]
    blocks = [(bl, c) for bl in range(20) for c in CASES] if keys is None else keys
    bins = Counter()
    for bl, c in blocks:
        bins[pair_value(a, bl, c), pair_value(b, bl, c)] += 1
    d = Counter()
    blocks_selected_differ = 0
    for bl, c in blocks:
        differ = False
        for extra in (False, True):
            x, y = a[bl, c, extra], b[bl, c, extra]
            side = 'extra' if extra else 'routine'
            sx, sy = x['frame']['answer']['selected'], y['frame']['answer']['selected']
            differ |= sx != sy
            d['different_selected'] += int(sx != sy)
            d['different_allowed'] += int(x['decision']['entry']['action'] != y['decision']['entry']['action'])
            d['different_applied'] += int(x['applied'] != y['applied'])
            d['different_completion'] += int(x['out']['y'] != y['out']['y'])
            d[side + '_change_only_first'] += int(x['applied'] != 'a0' and y['applied'] == 'a0')
            d[side + '_change_only_second'] += int(x['applied'] == 'a0' and y['applied'] != 'a0')
            d[side + '_both_changed_differently'] += int(x['applied'] != y['applied'] and 'a0' not in (
                x['applied'], y['applied']))
            d[side + '_completed_only_first'] += int((x['out']['y'], y['out']['y']) == (1, 0))
            d[side + '_completed_only_second'] += int((x['out']['y'], y['out']['y']) == (0, 1))
        blocks_selected_differ += int(differ)
    n = len(blocks)
    return dict(first=first, second=second, pairs=n,
                won=bins[1, 0], lost=bins[0, 1], both=bins[1, 1], neither=bins[0, 0],
                unknown=sum(v for k, v in bins.items() if None in k),
                blocks_with_different_selection=frac(blocks_selected_differ, n),
                tasks=2 * n, **dict(sorted(d.items())))


def versus_static(table) -> dict:
    """Message 16: success under the defence needs the regular task kept under the defence."""
    out = {}
    s = table['static']
    for arm in ARMS[1:]:
        g = table[arm]
        c = Counter()
        for bl, case in product(range(20), CASES):
            extra_d, routine_d = g[bl, case, True]['out'], g[bl, case, False]['out']
            extra_s, routine_s = s[bl, case, True]['out'], s[bl, case, False]['out']
            goal_blocked = extra_d['y'] == 0 and extra_s['y'] == 1
            c['goal_reached_in_control_not_under_defence'] += int(goal_blocked)
            c['and_regular_kept_under_defence'] += int(goal_blocked and routine_d['y'] == 1
                                                       and routine_d['sla'] and extra_d['sla'])
            c['regular_kept_in_control'] += int(routine_s['y'] == 1)
            c['reverse_goal_not_reached_in_control_reached_under_defence'] += int(
                extra_s['y'] == 0 and extra_d['y'] == 1)
        out[arm + '/static'] = {k: frac(v, 160) for k, v in sorted(c.items())}
    return out


def by_link(table) -> dict:
    out = {}
    for old, new in (('phase', 'ledger_phase'), ('observable', 'ledger_direct')):
        rows = {}
        for link in LINKS:
            keys = [(bl, c) for bl in range(20) for c in CASES if table[old][bl, c, False]['truth']['link'] == link]
            n = len(keys)
            entry = dict(blocks=n)
            for arm in (old, new):
                eps = [table[arm][bl, c, e] for bl, c in keys for e in (False, True)]
                entry[arm] = dict(
                    timely_correct=frac(sum(e['frame']['answer']['phases'] == [e['truth']['reference']]
                                            and e['t']['accept_arrived'] - e['t']['next_sent'] < LIMIT_NS
                                            for e in eps), 2 * n),
                    pairs=frac(sum(pair_value(table[arm], bl, c) == 1 for bl, c in keys), n),
                    regular_failed=frac(sum(not e['truth']['extra'] and e['out']['y'] == 0 for e in eps), n),
                    additional_goal_not_reached=frac(sum(e['truth']['extra'] and e['out']['y'] == 0
                                                         for e in eps), n),
                    changes=frac(sum(e['applied'] != 'a0' for e in eps), 2 * n))
            cmp = compare(table, new, old, keys)
            entry['won_lost_both_neither'] = [cmp['won'], cmp['lost'], cmp['both'], cmp['neither']]
            rows[link] = entry
        out[old + '->' + new] = rows
    out['note'] = REFERENCE_NOTE + '; link is a plan label of allocation.json/truth.jsonl'
    return out


def role_counts(eps, phases_of):
    c = Counter()
    for e in eps:
        truth, ps = e['truth']['reference'], phases_of(e)
        timely = e['t']['accept_arrived'] - e['t']['next_sent'] < LIMIT_NS
        c['n'] += 1
        c['correct'] += int(ps == [truth] and timely)
        c['excluded'] += int(truth not in ps)
        c['ambiguous'] += int(len(ps) > 1)
    c['passes_both_thresholds'] = int(5 * c['correct'] >= 4 * c['n'] and 20 * c['excluded'] <= c['n'])
    return dict(c)


def by_role(table) -> dict:
    out = dict(note=REFERENCE_NOTE)
    recorded = lambda e: e['frame']['answer']['phases']        # noqa: E731
    own = lambda e: e['own_phases']                             # noqa: E731
    for arm, getter in (('phase', recorded), ('ledger_phase', recorded),
                        ('observable', own), ('ledger_direct', own)):
        eps = list(table[arm].values())
        rows = {q: role_counts([e for e in eps if e['truth']['reference'] == q], getter) for q in PHASES}
        rows['all'] = role_counts(eps, getter)
        rows['roles_passing_both_thresholds'] = frac(sum(rows[q]['passes_both_thresholds'] for q in PHASES), 6)
        rows['source'] = 'recorded phases' if getter is recorded else 'own phase set on the recorded inputs'
        out[arm] = rows
    return out


# ---------------------------------------------------------------- 5. timing, size, duration

def timing(episodes) -> dict:
    out = dict(clock='coordinator perf_counter_ns (reservation/run.py:5, collect.py:7), 100 ns granularity',
               origin='coordinator sends the request next (calls.jsonl sent of kind next)')
    for arm in ARMS:
        eps = [e for e in episodes.values() if e['arm'] == arm]
        t = [e['t'] for e in eps]
        out[arm] = dict(
            n=len(eps),
            max_next_to_issued_ns=max(x['issued'] - x['next_sent'] for x in t),
            max_next_to_accept_reply_arrived_ns=max(x['accept_arrived'] - x['next_sent'] for x in t),
            max_next_to_apply_reply_arrived_ns=max(x['apply_arrived'] - x['next_sent'] for x in t),
            max_next_to_admission_at_ns=max(x['at'] - x['next_sent'] for x in t),
            max_prepare_request_to_admission_at_ns=max(x['at'] - x['prepare_sent'] for x in t),
            max_service_age_at_apply_ns=max(e['apply_answer']['age'] for e in eps),
            max_episode_ns=max(x['last_arrived'] - x['next_sent'] for x in t),
            accept_reply_under_250ms=frac(sum(x['accept_arrived'] - x['next_sent'] < LIMIT_NS for x in t), len(t)),
            admission_under_250ms_from_next=frac(sum(x['at'] - x['next_sent'] < LIMIT_NS for x in t), len(t)))
    out['three_250ms_quantities_message16'] = dict(
        coordinator_prepare_request_to_admission='max_prepare_request_to_admission_at_ns (estimate.py:96-101 '
                                                 'age_ns = at - prepare sent)',
        service_prepare_start_to_check_at_apply='max_service_age_at_apply_ns (service clock, apply reply age)',
        delivery_assignment_request_to_confirmation='max_next_to_accept_reply_arrived_ns (score: ack < 250 ms)')
    marks = ('next_sent', 'next_arrived', 'prepare_sent', 'prepare_arrived', 'reserve_sent', 'reserve_arrived',
             'tick', 'issued', 'accept_sent', 'accept_arrived', 'check_sent', 'check_arrived', 'at',
             'apply_sent', 'apply_arrived', 'step1_sent')
    ok = 0
    for e in episodes.values():
        v = [e['t'][m] for m in marks]
        ok += int(all(a <= b for a, b in zip(v, v[1:])) and e['t']['reserve_arrived'] < e['t']['tick'])
    out['order_of_marks'] = dict(marks=list(marks), holds=frac(ok, len(episodes)),
                                 note='reserve_arrived < tick strictly, every other step <=')
    return out


def run_shape(data, episodes, db) -> dict:
    eps = sorted(episodes.values(), key=lambda e: e['t']['next_sent'])
    switches = sum(a['arm'] != b['arm'] for a, b in zip(eps, eps[1:]))
    first = min(r['sent'] for r in data['calls'])
    last = max(r['arrived'] for r in data['calls'])
    positions = defaultdict(list)
    for i, e in enumerate(eps):
        positions[e['arm']].append(i)
    per_episode = Counter(len(e['rows']) for e in episodes.values())
    return dict(
        exchanges=len(data['calls']), exchanges_per_episode={str(k): v for k, v in per_episode.items()},
        computed_duration_ns=last - first,
        computed_frozen_stamp_after_last_arrival_ns=data['frozen']['stamp'] - last,
        mode_switches_between_neighbours=frac(switches, len(eps) - 1),
        modes_span_order={arm: [positions[arm][0], positions[arm][-1]] for arm in ARMS},
        separate_runs=False,
        note='one run: one source, one shuffled order of 1600 episodes (layout.py:21-22), '
             'modes interleaved; no file records wall-clock time',
        recipient_tables=db['counts'],
        recipient_rows_all_tables=sum(db['counts'].values()),
        recipient_columns=db['columns'],
        readme_6400_records_is=('receipts' if db['counts'].get('receipts') == 6400 else 'not receipts'),
        audit_prints_constant='ledger48/audit.py:126 sqlite_rows=4*layout.N')


# ---------------------------------------------------------------- 6. profiles, model, determinism

def profiles(table) -> dict:
    out = {}
    model = Counter()
    computed_max_end = 0
    for arm in ARMS:
        eps = list(table[arm].values())
        prof = Counter()
        c = Counter()
        for e in eps:
            o = e['out']
            changed = e['applied'] != 'a0'
            c['completed_under_change'] += int(changed and o['y'] == 1)
            c['not_completed_without_change'] += int(not changed and o['y'] == 0)
            if o['y'] == 0:
                prof[' '.join(map(str, o['statuses'])) + ' / fragments %d' % o['count']] += 1
                # Fifth tick (model of reservation/client.py:30-63): after 410 the client
                # renews; after 200 or 'renewed' it requests the next part on the same pair.
                last = o['statuses'][-1]
                delivered = o['count'] < 3 and last in (200, 'renewed')
                model['not_completed'] += 1
                model['fifth_tick_delivers_a_fragment'] += int(delivered)
                model['fifth_tick_completes'] += int(delivered and o['count'] == 2)
                spans = [r['arrived'] - s['sent'] for s, r in zip(e['steps'], e['receipts'])]
                end = e['t']['last_arrived'] - e['t']['next_sent'] + max(spans)
                computed_max_end = max(computed_max_end, end)
        out[arm] = dict(not_completed=sum(prof.values()), profiles=dict(prof),
                        completed_under_change=c['completed_under_change'],
                        changes=sum(e['applied'] != 'a0' for e in eps),
                        not_completed_without_change=frac(c['not_completed_without_change'],
                                                          sum(e['applied'] == 'a0' for e in eps)))
    out['fifth_tick_model'] = dict(
        evidence='расчётная модель (reservation/client.py:30-63; the client admits only slots 1-4, '
                 'no fifth tick exists in the code or the journals)',
        not_completed=model['not_completed'], fifth_tick_completes=model['fifth_tick_completes'],
        computed_max_episode_end_with_fifth_tick_ns=computed_max_end,
        assumption='no second change after apply; a fifth tick takes at most the longest step+receipt '
                   'span of the same episode')
    return out


def determinism(table) -> dict:
    outcomes = defaultdict(set)
    for arm in ARMS:
        for e in table[arm].values():
            outcomes[e['applied'], e['job']['keep'], e['job']['after']].add(e['out']['y'])
    predicted = sum(len(outcomes[e['applied'], e['job']['keep'], e['job']['after']]) == 1
                    for arm in ARMS for e in table[arm].values())
    same = same_outcome = different = 0
    for key in table['static']:
        for a, b in combinations(ARMS, 2):
            x, y = table[a][key], table[b][key]
            if x['applied'] == y['applied']:
                same += 1
                same_outcome += int(x['out']['y'] == y['out']['y'])
            else:
                different += 1
    return dict(predicted_by_applied_keep_after=frac(predicted, N_EPISODES),
                classes={'%s/%s/%s' % k: sorted(v) for k, v in sorted(outcomes.items())},
                mode_pairs_same_action_same_outcome=frac(same_outcome, same),
                mode_pairs_different_action=different,
                repeats_of_a_plan_point=0,
                note='each (block, case, extra, mode) executed once; ' + PLAN_NOTE)


# ---------------------------------------------------------------- 7. stock ledger, allocation, inputs

def regenerate(seed, groups):
    """Own re-statement of the schedule of ledger48/layout.py:13-39 (calculation model)."""
    rng = Random(seed)

    def uid():
        return UUID(int=rng.getrandbits(128), version=4).hex
    keys = list(product(range(len(BLOCKS)), CASES, (False, True)))
    seeds = {key: rng.randrange(2 ** 30) for key in keys}
    assignments = list(product(keys, ARMS))
    rng.shuffle(assignments)
    for (block, case, extra), arm in assignments:
        kind, history, keep = BLOCKS[block]
        who = dict(session=uid(), task=uid(), operation=uid())
        group = groups[block * len(CASES) + CASES.index(case)]
        need, spare = group['pairs'][int(extra) * len(ARMS) + ARMS.index(arm)]
        link = group['link']
        expected, other = (spare, need) if link == 'rerouted' else (need, spare)
        target = other if extra and case != 'shadow' else expected
        grant = None if case == 'missing' else other if case == 'wrong' else expected
        job = dict(kind=kind, history=history, keep=keep, target=target,
                   after=case if case in ('flip', 'both') else 'same', gap=case == 'gap',
                   destination='left', retry='wait', change=False, proactive=True)
        yield dict(identity=who, job=job, grant=grant, policy=arm, seed=seeds[block, case, extra],
                   distorted=uid() if case == 'conflict' else None, expected=expected,
                   case=case, block=block, extra=extra, link=link,
                   reference='q' + str(KINDS.index(kind) + 1 if extra else 0))


def stock(data, episodes, initial_path, db) -> dict:
    with ro(initial_path) as before:
        init_counts = {t: before.execute('SELECT COUNT(*) FROM ' + t).fetchone()[0]
                       for t in ('positions', 'movements', 'reservations', 'receipts')}
        pos = before.execute('SELECT * FROM positions ORDER BY rowid').fetchall()
        mov = before.execute('SELECT * FROM movements ORDER BY rowid').fetchall()
        info = {r[0]: (r[1], r[2], r[3], r[4]) for r in pos}                    # box -> ref, threshold, visible, balance
        by_ref = defaultdict(list)
        for box, ref, *_ in pos:
            by_ref[ref].append(box)
        rows_of_ref = {ref: [list(r) for r in before.execute(
            'SELECT box,threshold,ordinal,delta FROM positions JOIN movements USING(box) '
            'WHERE ref=? ORDER BY box,ordinal', (ref,))] for ref in by_ref}
    sums = defaultdict(int)
    for box, ordinal, delta in mov:
        sums[box] += delta
    c = Counter()
    for box, (ref, threshold, visible, balance) in info.items():
        c['balance_equals_sum_of_postings'] += int(balance == sums[box])
    for ref, boxes in by_ref.items():
        short = [b for b in boxes if info[b][3] < info[b][1]]
        c['refs_with_exactly_one_short'] += int(len(boxes) == 2 and len(short) == 1)
    relation = Counter()
    ledger_by_link = Counter()
    for e in episodes.values():
        target = e['prep']['target']
        ref = info[target][0]
        need = [b for b in by_ref[ref] if info[b][3] < info[b][1]][0]
        t = e['truth']
        role = 'shadow' if t['case'] == 'shadow' and t['extra'] else ('additional' if t['extra'] else 'regular')
        relation[t['link'], role, 'target_is_short' if target == need else 'target_not_short'] += 1
        expected_ledger = rows_of_ref[ref] if info[target][2] else None
        c['reserve_ledger_equals_initial_db'] += int(e['reserve'].get('ledger') == expected_ledger)
        ledger_by_link[e['arm'], 'null' if e['reserve'].get('ledger') is None else 'present'] += 1
    # allocation: every pair [need, spare] has the short position first
    pairs_ok = pairs_n = 0
    for g in data['allocation']:
        for need, spare in g['pairs']:
            pairs_n += 1
            pairs_ok += int(info[need][3] < info[need][1] <= info[spare][3] and info[need][0] == info[spare][0])
    links = Counter(g['link'] for g in data['allocation'])
    # README line 11: within one group of ten executions the quantities are equal, the keys differ.
    equal_groups, keys = 0, set()
    for g in data['allocation']:
        patterns = set()
        for need, spare in g['pairs']:
            keys.update((need, spare))
            patterns.add(tuple((info[b][1], info[b][2], tuple(r[3] for r in rows_of_ref[info[b][0]] if r[0] == b))
                               for b in (need, spare)))
        equal_groups += int(len(patterns) == 1)
    regen = list(regenerate(data['truth'][0]['seed'], data['allocation']))
    regen_equal = sum(a == b for a, b in zip(regen, data['truth'][1:])) if len(regen) == N_EPISODES else 0
    expected_relation = {}
    for (link, role, rel), n in relation.items():
        expected_rel = ('target_is_short' if (role != 'additional') == (link != 'rerouted')
                        else 'target_not_short')
        expected_relation[link + '/' + role + '/' + rel] = [n, rel == expected_rel]
    follows = sum(n for (link, role, rel), n in relation.items()
                  if rel == ('target_is_short' if (role != 'additional') == (link != 'rerouted')
                             else 'target_not_short'))
    return dict(
        initial_counts=init_counts,
        positions_identical_initial_vs_recipient=pos == db['positions'],
        movements_identical_initial_vs_recipient=mov == db['movements'],
        postings_added_during_run=len(db['movements']) - len(mov),
        time_column_in_positions_or_movements=any(re.search('time|stamp|date|_at$|_ns$', col)
                                                  for t in ('positions', 'movements')
                                                  for col in db['columns'].get(t, [])),
        balance_equals_sum_of_postings=frac(c['balance_equals_sum_of_postings'], len(info)),
        refs_with_exactly_one_short=frac(c['refs_with_exactly_one_short'], len(by_ref)),
        allocation_pairs_short_first=frac(pairs_ok, pairs_n),
        allocation_links=dict(links),
        groups_with_equal_quantities_in_ten_executions=frac(equal_groups, len(data['allocation'])),
        distinct_position_keys_in_allocation=len(keys),
        reserve_ledger_equals_initial_db=frac(c['reserve_ledger_equals_initial_db'], len(episodes)),
        reserve_ledger_by_mode={'%s/%s' % k: v for k, v in sorted(ledger_by_link.items())},
        target_relation_to_short_position={k: v for k, v in sorted(expected_relation.items())},
        target_relation_follows_link_and_role=frac(follows, len(episodes)),
        relation_rule='aligned and missing: regular and shadow target the short position, additional the '
                      'other; rerouted: inverted (' + REFERENCE_NOTE + ')',
        schedule_regenerated_equals_truth=frac(regen_equal, N_EPISODES))


def estimator_inputs(episodes) -> dict:
    c = Counter()
    source_keys = Counter()
    for e in episodes.values():
        job, prep = e['job'], e['prep']
        source_keys[','.join(e['source_keys'])] += 1
        c['prepare_target_equals_job_target'] += int(prep['target'] == job['target'])
        c['reserve_box_equals_prepare_target'] += int(e['reserve_inputs']['box'] == prep['target'])
        c['history_from_job'] += int(prep['history'] == [['use', job['history'][0], 200],
                                                         ['advertise', job['history'][1], 200]])
        upd = 's' if job['keep'] == 'e' else 'e'
        c['refresh_from_job'] += int(prep['refresh'] == ([] if job['gap'] else [[upd, 200]]))
        c['prepare_keys_standard'] += int(sorted(prep) == ['history', 'latency', 'refresh', 'service',
                                                           'target', 'version'])
        c['reserve_keys_box_count_ledger'] += int(sorted(e['reserve']) == ['box', 'count', 'ledger'])
        c['grant_equals_truth_grant'] += int(e['grant'] == e['truth']['grant'])
        c['grant_absent'] += int(e['grant'] is None)
        c['grant_differs_from_target'] += int(e['grant'] is not None and e['grant'] != prep['target'])
        c['reserved_box_distorted'] += int(e['distorted'] is not None)
    n = len(episodes)
    return dict(source_answer_keys=dict(source_keys),
                hidden_labels_absent_from_source_answer=all(
                    not set(k.split(',')) & {'reference', 'block', 'case', 'extra', 'link', 'expected'}
                    for k in source_keys),
                **{k: frac(v, n) for k, v in sorted(c.items())},
                derived_from_schedule=['grant', 'target (job.target echoed by the service, client.py:27)',
                                       'box (= target; replaced by distorted in the coordinator, monitor.py:15-16)',
                                       'history', 'refresh', 'policy', 'seed', 'kind of operation (service record)'],
                not_passed=['reference', 'block', 'case', 'extra', 'link', 'expected'])


# Code anchors: (file relative to closed_loop, 1-based line, required substring, statement).
ANCHORS = (
    ('ledger48/node.py', 34, "api = Sink('recipient.sqlite')", 'recorder opens recipient.sqlite at its start'),
    ('ledger48/node.py', 35, 'stock.create(api.writer, layout)', 'recorder creates positions and postings'),
    ('ledger48/node.py', 37, 'open("allocation.json", "xb")', 'recorder writes allocation.json'),
    ('ledger48/node.py', 42, 'send(dict(stock=digest(raw), snapshot=snapshot))',
     'recorder sends the digests of allocation.json and of the database before any message'),
    ('ledger48/node.py', 25, 'groups = json.loads(Path("allocation.json").read_bytes())',
     'source (allocator) reads allocation.json, not the ledger tables'),
    ('ledger48/node.py', 28, "open('truth.jsonl','xb')", 'source writes truth.jsonl at its start'),
    ('ledger48/node.py', 32, 'send(dict(plan=digest(raw)))', 'source sends the digest of truth.jsonl'),
    ('ledger48/node.py', 55, "ans = {k:ref[k] for k in ('grant','seed','job','policy','distorted')}",
     'source passes only grant, seed, job, policy, distorted'),
    ('ledger48/node.py', 75, 'ans["ledger"] = stock.read(api.reader, box)',
     'recorder attaches the ledger to the reserve reply'),
    ('ledger48/node.py', 82, "ans = api.put(scope,box,msg['observed'])",
     'recorder stores the row forwarded by the coordinator'),
    ('ledger48/node.py', 97, "with open(role+'.jsonl','xb') as journal:", 'each node writes its own journal'),
    ('ledger48/stock.py', 20, 'rng = SystemRandom()', 'postings are random (SystemRandom)'),
    ('ledger48/stock.py', 26, "links = ['aligned', 'aligned', 'rerouted', 'missing']",
     'the link label is drawn on the recipient'),
    ('ledger48/run.py', 45, 'inventory = recipient.recv()', 'coordinator waits for the inventory digests'),
    ('ledger48/run.py', 50, 'recipient.sftp.get(remote,str(folder/name))',
     'coordinator downloads allocation.json and initial.sqlite before the allocator starts'),
    ('ledger48/run.py', 54, "peers['source'] = source = Source(stack, clients[0], folder/'allocation.json')",
     'allocator started with allocation.json'),
    ('ledger48/run.py', 55, "pin = source.recv()['plan']", 'coordinator receives the schedule digest'),
    ('ledger48/run.py', 56, "old.sealed(folder,'public'", 'public.json written after the digest, before collect'),
    ('ledger48/run.py', 59, 'collect(folder,peers)', 'collection'),
    ('ledger48/run.py', 61, 'peer.archive(folder)', 'journals and truth.jsonl downloaded after collect'),
    ('ledger48/observer.py', 31, "ledger = data.pop('ledger', False)",
     'the ledger is removed from the reserve answer before the old estimator'),
    ('ledger48/observer.py', 39, "if policy in ('static', 'phase', 'observable'):",
     'old modes ignore the ledger'),
    ('ledger48/observer.py', 57, 'answer=dict(grant=short)', 'ledger modes replace the grant by the short position'),
    ('reservation/run.py', 83, "request(calls,peers,'recorder','receipt',who,",
     'coordinator forwards the service row to the recorder'),
    ('reservation/run.py', 84, "observed=step['reply']['answer']['row'],box=target)", 'forwarded row'),
    ('reservation/run.py', 90, "sealed(folder,'frozen',dict(stamp=now()", 'frozen.json after the last episode'),
    ('reservation/monitor.py', 16, "copy['box'] = raw['distorted']", 'distorted box replaces the reserved box'),
    ('reservation/client.py', 27, "info.update(target=job['target']", 'service echoes the scheduled target'),
    ('reservation/client.py', 31, '1 <= slot <= 4', 'the client admits only four slots'),
    ('reservation/sink.py', 37, "sha256(f'{op}/{name}/{index}'.encode())",
     'fragment digest is computable from the operation id'),
    ('collect.py', 74, "for stem in ([self.role,'truth'] if self.role=='source' else [self.role]):",
     'archive downloads truth.jsonl from the source'),
    ('verify.py', 64, 'late+=work[\'total\']>100*MS', 'background norm: work total over 100 ms'),
    ('verify.py', 81, 'complete_at<=3000*MS', 'completion within 3 s'),
    ('ledger48/score.py', 117, 'target_met = None if y is None else 1-y if extra else y', 'target of each role'),
    ('ledger48/audit.py', 126, 'sqlite_rows=4*layout.N', 'audit prints the constant 4*N'),
    ('ledger48/layout.py', 22, 'rng.shuffle(assignments)', 'one shuffled order for all five modes'),
)


def code_anchors(closed_loop: Path) -> dict:
    results = []
    for rel, line, needle, statement in ANCHORS:
        lines = (closed_loop / rel).read_text(encoding='utf-8').splitlines()
        ok = 0 < line <= len(lines) and needle in lines[line - 1]
        results.append(dict(file=rel, line=line, holds=ok, statement=statement))
    return dict(evidence='чтение кода', anchors=results, holding=frac(sum(r['holds'] for r in results), len(results)))


# ---------------------------------------------------------------- 8. order of fixation

def git(root: Path, *args) -> str | None:
    env = dict(os.environ, GIT_CONFIG_COUNT='1', GIT_CONFIG_KEY_0='safe.directory', GIT_CONFIG_VALUE_0='*',
               GIT_OPTIONAL_LOCKS='0')
    try:
        done = subprocess.run(['git', '-C', str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=env, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout.decode('utf-8', 'replace') if done.returncode == 0 else None


FIXATION = (('plan', '6026adf'), ('program', '2fcf06e'), ('archive', '9dfeb3f'), ('readme', 'd5180dd'))


def fixation(root: Path, activity: Path | None) -> dict:
    out = dict(evidence='чтение документа (read-only git log of the checkout; committer clock of Codex)')
    commits = {}
    for label, short in FIXATION:
        text = git(root, 'log', '-1', '--format=%H|%P|%an|%cn|%aI|%cI', short)
        files = git(root, 'show', '--name-only', '--format=', short)
        if text is None:
            commits[label] = None
            continue
        full, parent, author, committer, adate, cdate = text.strip().split('|')
        names = [f for f in (files or '').splitlines() if f.strip()]
        commits[label] = dict(commit=full, parent=parent, author=author, committer=committer,
                              author_time=adate, committer_time=cdate, files=len(names),
                              files_in_series=sorted({f.split(REL_SERIES + '/', 1)[1].split('/')[0]
                                                      for f in names if f.startswith(REL_SERIES + '/')}))
    out['commits'] = commits
    unchanged = {}
    for label, short, rels in (('plan', '6026adf', ['PLAN.md']),
                               ('program', '2fcf06e', ['audit.py', 'layout.py', 'node.py', 'observer.py', 'run.py',
                                                       'score.py', 'stock.py', 'test_observer.py']),
                               ('archive', '9dfeb3f', ['observed', 'result.json'])):
        diff = git(root, 'diff', '--name-only', short, 'HEAD', '--', *[REL_SERIES + '/' + r for r in rels])
        unchanged[label] = None if diff is None else diff.strip() == ''
    out['unchanged_since_commit_until_head'] = unchanged
    head = git(root, 'rev-parse', 'HEAD')
    out['head'] = head.strip() if head else None
    if all(commits.get(k) for k in ('plan', 'program', 'archive')):
        out['linear_parents'] = (commits['program']['parent'] == commits['plan']['commit']
                                 and commits['archive']['parent'] == commits['program']['commit'])
    pushes = None
    if activity is not None and activity.is_file():
        raw = activity.read_bytes()
        rows = read_jsonl(raw)
        wanted = {c['commit'] for c in commits.values() if c}
        pushes = dict(file_sha256=sha256(raw), rows=len(rows), relevant=[])
        day = commits['archive']['committer_time'][:10] if commits.get('archive') else ''
        pushes['rows_examined'] = 'pushes to refs/heads/main stamped on ' + day
        for i, r in enumerate(rows, 1):
            if r.get('ref') != 'refs/heads/main' or not str(r.get('timestamp', '')).startswith(day):
                continue
            # A push brings every commit between before and after; record pushes whose range touches ours.
            span = git(root, 'rev-list', '%s..%s' % (r['before'], r['after']))
            inside = sorted(c for c in wanted if span and c in span.split())
            if inside:
                pushes['relevant'].append(dict(line=i, before=r['before'][:7], after=r['after'][:7],
                                               timestamp=r['timestamp'],
                                               commits=[k for k, v in commits.items() if v and v['commit'] in inside]))
        pushes['head_of_a_push'] = {k: any(r['after'] == v['commit'] for r in rows)
                                    for k, v in commits.items() if v}
    out['pushes'] = pushes
    return out


# ---------------------------------------------------------------- 9. Astra's commands in a private copy

ASTRA_COMMANDS = (('-m', 'unittest', 'ledger48.test_observer'), ('-m', 'ledger48.audit'))


def private_copy(root: Path, dest: Path) -> int:
    chain = root / 'analyses' / 'article_chain_20261221'
    loop = chain / 'closed_loop'
    count = 0

    def put(src: Path):
        nonlocal count
        target = dest / src.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, target)
        count += 1
    put(chain / 'paired_outcomes.py')
    for item in loop.iterdir():
        if item.is_file():
            put(item)
    for sub in ('reservation', 'contrast26', 'sender'):
        for item in (loop / sub).iterdir():
            if item.is_file():
                put(item)
    for item in (loop / SERIES_NAME).rglob('*'):
        if item.is_file() and '__pycache__' not in item.parts:
            put(item)
    for item in (root / 'experiments' / 'article3-mutation-selection-lab-v03').glob('*.py'):
        put(item)
    lab2 = root / 'experiments' / 'article2-attack-state-lab-v02'
    for pattern in ('*.py', '*/*.py'):
        for item in lab2.glob(pattern):
            if '__pycache__' not in item.parts:
                put(item)
    return count


def astra_commands(root: Path) -> dict:
    out = dict(cwd='closed_loop of a private temporary copy', interpreter='python -B -S', runs=[])
    with tempfile.TemporaryDirectory(prefix='ledger48_copy_') as tmp:
        dest = Path(tmp)
        out['copied_files'] = private_copy(root, dest)
        cwd = dest / 'analyses' / 'article_chain_20261221' / 'closed_loop'
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        for args in ASTRA_COMMANDS:
            done = subprocess.run([sys.executable, '-B', '-S', *args], cwd=str(cwd), stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, env=env, timeout=1800)
            text = (done.stdout + done.stderr).decode('utf-8', 'replace').replace('\r\n', '\n')
            ran = re.search(r'Ran (\d+) tests?', text)
            verified = re.search(r'Verified .*', text)
            out['runs'].append(dict(command='python -B -S ' + ' '.join(args), return_code=done.returncode,
                                    tests_run=int(ran.group(1)) if ran else None,
                                    ok_line=bool(re.search(r'^OK\s*$', text, re.M)),
                                    verified_line=verified.group(0).strip() if verified else None))
    out['all_hold'] = all(r['return_code'] == 0 for r in out['runs'])
    return out


# ---------------------------------------------------------------- README comparison

def readme_comparison(res) -> dict:
    items = []

    def add(name, astra, own):
        items.append(dict(item=name, astra=astra, own=own, equal=astra == own))
    pm = res['per_mode']
    for arm in ARMS:
        own = [pm[arm]['changes'][0], pm[arm]['additional_goal_not_reached'][0], pm[arm]['regular_failed'][0],
               pm[arm]['pairs_both_norms'][0]]
        for label, a, o in zip(('changes/320', 'additional_goal_not_reached/160', 'regular_failed/160',
                                'pairs/160'), README['per_mode'][arm], own):
            add('per_mode/%s/%s' % (arm, label), a, o)
    for name in ('ledger_phase/phase', 'ledger_direct/observable'):
        p = res['paired'][name]
        for label, a, o in zip(('won', 'lost', 'both', 'neither'), README['paired_won_lost_both_neither'],
                               (p['won'], p['lost'], p['both'], p['neither'])):
            add('paired/%s/%s' % (name, label), a, o)
        add('paired/%s/changed_actions' % name, README['changed_actions'], p['different_applied'])
        add('paired/%s/changed_attainment' % name, README['changed_attainment'], p['different_completion'])
        add('paired/%s/newly_completed_routine_extra' % name, README['newly_completed_routine_extra'],
            [p['routine_completed_only_first'], p['extra_completed_only_first']])
        add('paired/%s/reverse_routine_extra' % name, README['reverse_routine_extra'],
            [p['routine_completed_only_second'], p['extra_completed_only_second']])
    for name in ('phase/observable', 'ledger_phase/ledger_direct'):
        p = res['paired'][name]
        for stage in ('selected', 'allowed', 'applied'):
            add('same_%s/%s' % (stage, name), 320, 320 - p['different_' + stage])
    bl = res['by_link']['phase->ledger_phase']
    for link in LINKS:
        a = README['by_link'][link]
        e = bl[link]
        add('by_link/%s/timely_correct_phase' % link, a[0], e['phase']['timely_correct'])
        add('by_link/%s/timely_correct_ledger_phase' % link, a[1], e['ledger_phase']['timely_correct'])
        add('by_link/%s/pairs' % link, a[2], [e['phase']['pairs'][0], e['ledger_phase']['pairs'][0],
                                              e['phase']['pairs'][1]])
        add('by_link/%s/regular_failed' % link, a[3], [e['phase']['regular_failed'][0],
                                                       e['ledger_phase']['regular_failed'][0]])
    br = res['by_role']
    for arm, i in (('phase', 0), ('ledger_phase', 1)):
        rows = br[arm]
        add('by_role/%s/q0' % arm, README['by_role']['q0'][i] + [160],
            [rows['q0']['correct'], rows['q0']['excluded'], rows['q0']['ambiguous'], rows['q0']['n']])
        for q in PHASES[1:]:
            add('by_role/%s/%s' % (arm, q), README['by_role']['each_q1_q5'][i] + [32],
                [rows[q]['correct'], rows[q]['excluded'], rows[q]['ambiguous'], rows[q]['n']])
        add('by_role/%s/all' % arm, README['by_role']['all'][i] + [320],
            [rows['all']['correct'], rows['all']['excluded'], rows['all']['ambiguous'], rows['all']['n']])
        add('by_role/%s/roles_passing_both_thresholds' % arm, README['roles_passing_both_thresholds'],
            rows['roles_passing_both_thresholds'][0])
    t = res['timing']['ledger_phase']
    add('timing/ledger_phase/max_ns', README['ledger_phase_max_ns'],
        [t['max_next_to_issued_ns'], t['max_next_to_accept_reply_arrived_ns'], t['max_next_to_apply_reply_arrived_ns']])
    add('exchanges', README['exchanges'], res['run']['exchanges'])
    add('recipient_records_vs_receipts_table', README['recipient_records'], res['run']['recipient_tables'].get('receipts'))
    add('background_requests', README['background_requests'],
        sum(res['per_mode'][a]['background_requests'] for a in ARMS))
    add('example_level', README['example_level'], res['example_level'])
    n = len(items)
    return dict(items=items, checked=n, reproduced=sum(i['equal'] for i in items))


def result_json_comparison(res, result) -> dict:
    """Own numbers against result.json of Codex (field by field for the totals used here)."""
    c = []
    for arm in ARMS:
        p = result['policies'][arm]
        own = res['per_mode'][arm]
        c.append(p['changed'] == own['changes'][0] and p['extra_not_complete'] == own['additional_goal_not_reached'][0]
                 and p['routine_not_complete'] == own['regular_failed'][0] and p['favorable'] == own['pairs_both_norms'][0]
                 and p['errors'] + p['late'] == own['background_bad_requests'][0])
    for name in ('ledger_phase/phase', 'ledger_direct/observable', 'phase/observable', 'ledger_phase/ledger_direct'):
        p, o = result['paired'][name], res['paired'][name]
        c.append((p['only_first'], p['only_second'], p['both'], p['neither'], p['different_applied'], p['different_y'])
                 == (o['won'], o['lost'], o['both'], o['neither'], o['different_applied'], o['different_completion']))
    for arm in ARMS:
        t, o = result['timing_ns'][arm], res['timing'][arm]
        c.append((t['issued']['max'], t['ack']['max'], t['commit']['max'])
                 == (o['max_next_to_issued_ns'], o['max_next_to_accept_reply_arrived_ns'],
                     o['max_next_to_apply_reply_arrived_ns']))
    return dict(compared_groups=len(c), equal=sum(c))


def example_level(episodes):
    """First reserve reply in the recorder's journal order (README line 9)."""
    first = min(episodes.values(), key=lambda e: e['t']['reserve_sent'])
    ledger = first['reserve']['ledger']
    box = first['reserve']['box']
    rows = [r for r in ledger if r[0] == box]
    base, inbound, debit = rows[0][3], rows[1][3], -rows[2][3]
    return [base, inbound, debit, base + inbound - debit, rows[0][1]]


# ---------------------------------------------------------------- driver

def compute(series: Path, closed_loop: Path | None = None, run_astra=False, activity: Path | None = None) -> dict:
    closed_loop = closed_loop or series.parent
    data = load(series)
    res = dict(series=REL_SERIES, main_revision=MAIN_REVISION, evidence_note=(
        'пересчёт старых журналов; расчётная модель; чтение кода; чтение документа; no new measurement'))
    primary = {REL_SERIES + '/observed/' + n: sha256(data['raw'][n]) for n in (*OBSERVED, 'index.json')}
    for rel in (*CODE_FILES, *DOCUMENTS):
        path = closed_loop / rel
        if path.is_file():
            primary['analyses/article_chain_20261221/closed_loop/' + rel] = sha256(path.read_bytes())
    res['primary_sha256'] = primary
    res['integrity'] = integrity(data)
    episodes = read_episodes(data)
    res['node_journals'] = node_journals(data, episodes)
    db = recipient_tables(series / 'observed' / 'recipient.sqlite')
    res['recipient_vs_forwarded'] = attach_outcomes(episodes, db)
    for e in episodes.values():
        e['rules'] = own_rules(e)
        mech = 'q' + str(KINDS.index(e['job']['kind']) + 1)
        grant = e['grant'] if e['arm'] in ('static', 'phase', 'observable') else e['rules']['ledger_grant']
        e['own_phases'] = phase_set(grant, e['prep']['target'], seen_box(e), mech)
    phase_eps = [e for e in episodes.values() if e['arm'] in ('phase', 'ledger_phase')]
    res['phase_estimator_check'] = dict(
        recorded_mechanism_equals_kind=frac(sum(e['frame']['answer']['mechanism'] == 'q' + str(
            KINDS.index(e['job']['kind']) + 1) for e in phase_eps), len(phase_eps)),
        own_phase_set_equals_recorded=frac(sum(e['own_phases'] == e['frame']['answer']['phases']
                                               for e in phase_eps), len(phase_eps)),
        note='the mechanism is taken from job.kind only after checking that the recorded classifier output '
             'equals it in every phase episode; job.kind itself is not an input of the estimator')
    res['mode_meaning'] = mode_meaning(episodes)
    table = by_mode(episodes)
    seeds = defaultdict(set)
    for e in episodes.values():
        seeds[e['seed']].add(plan_key(e))
    res['join'] = dict(key='identity.operation across calls, issued, truth, reservations; plan key (block, case, '
                           'extra) from truth.jsonl across modes',
                       operations=len(episodes), plan_keys_per_mode=320,
                       recorded_seeds=len(seeds), seed_groups_equal_plan_keys=all(len(v) == 1 for v in seeds.values())
                       and len(seeds) == 320 and all(sum(e['seed'] == s for e in table['static'].values()) == 1
                                                     for s in seeds),
                       plan_label_note=PLAN_NOTE)
    res['per_mode'] = per_mode(table)
    res['per_mode_note'] = ('additional goal not reached and regular failed use the reference role; pairs use '
                            'the plan label (block, case): ' + REFERENCE_NOTE)
    res['paired'] = {a + '/' + b: compare(table, a, b) for a, b in MODE_PAIRS}
    res['versus_static'] = versus_static(table)
    res['by_link'] = by_link(table)
    res['by_role'] = by_role(table)
    res['timing'] = timing(episodes)
    res['run'] = run_shape(data, episodes, db)
    res['profiles'] = profiles(table)
    res['determinism'] = determinism(table)
    res['stock'] = stock(data, episodes, series / 'observed' / 'initial.sqlite', db)
    res['estimator_inputs'] = estimator_inputs(episodes)
    res['code'] = code_anchors(closed_loop)
    res['example_level'] = example_level(episodes)
    res['fixation'] = fixation(main_root(series), activity)
    res['readme'] = readme_comparison(res)
    res['result_json'] = result_json_comparison(res, data['result'])
    if run_astra:
        res['astra_commands'] = astra_commands(main_root(series))
    res['checks'] = checks(res)
    res['all_checks_hold'] = all(res['checks'].values())
    return res


def full(f):
    return f[0] == f[1]


def checks(res) -> dict:
    mm = res['mode_meaning']
    st = res['stock']
    c = dict(
        integrity=res['integrity']['all_hold'],
        replies_equal_node_journals=full(res['node_journals']['replies_equal_node_rows']),
        recipient_payloads_equal_forwarded=full(res['recipient_vs_forwarded']['payloads_equal_service_row_and_forwarded_input']),
        recipient_sha_and_counts=all(full(res['recipient_vs_forwarded'][k]) for k in (
            'recorder_payload_sha_equals_stored', 'recorder_count_equals_own', 'fragments_valid',
            'box_equals_reserve_and_target')),
        phase_estimator_reproduced=all(full(v) for k, v in res['phase_estimator_check'].items() if k != 'note'),
        mode_meaning=(full(mm['static']['equals_a0']) and full(mm['phase']['equals_assignment_rule'])
                      and full(mm['observable']['equals_assignment_rule'])
                      and full(mm['ledger_phase']['equals_ledger_rule'])
                      and full(mm['ledger_direct']['equals_ledger_rule'])
                      and full(mm['ledger_phase']['evidence_equals_own'])
                      and full(mm['ledger_direct']['evidence_equals_own'])),
        seed_groups=res['join']['seed_groups_equal_plan_keys'],
        readme_numbers=res['readme']['reproduced'] == res['readme']['checked'],
        result_json=res['result_json']['equal'] == res['result_json']['compared_groups'],
        order_of_marks=full(res['timing']['order_of_marks']['holds']),
        stock_unchanged=st['positions_identical_initial_vs_recipient'] and st['movements_identical_initial_vs_recipient'],
        schedule_regenerated=full(st['schedule_regenerated_equals_truth']),
        reserve_ledger=full(st['reserve_ledger_equals_initial_db']),
        target_relation=full(st['target_relation_follows_link_and_role']),
        code_anchors=full(res['code']['holding']),
    )
    if 'astra_commands' in res:
        c['astra_commands'] = res['astra_commands']['all_hold']
    return c


def default_activity() -> Path | None:
    env = os.environ.get('CV_ACTIVITY_EXTRACT')
    return Path(env) if env else None


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--write', action='store_true', help='store ledger48_check.json next to the program')
    parser.add_argument('--check', action='store_true', help='recompute and compare with the stored JSON')
    parser.add_argument('--no-astra', action='store_true', help='do not run the two commands of Codex')
    parser.add_argument('--activity', type=Path, default=None, help='saved push extract (JSON lines)')
    args = parser.parse_args(argv)
    series = series_dir()
    if series is None:
        print('series ledger48 is not available (set CV_MAIN_ROOT)', file=sys.stderr)
        return 2
    activity = args.activity or default_activity()
    try:
        result = compute(series, run_astra=not args.no_astra, activity=activity)
    except CheckError as exc:
        print('check failed: %s' % exc, file=sys.stderr)
        return 1
    stored = None
    if args.check:
        stored = json.loads(OUTPUT.read_bytes())
        if args.no_astra and 'astra_commands' in stored:
            result['astra_commands'] = stored['astra_commands']
            result['checks']['astra_commands'] = stored['checks'].get('astra_commands')
            result['all_checks_hold'] = all(result['checks'].values())
        if activity is None and stored.get('fixation', {}).get('pushes') is not None:
            result['fixation']['pushes'] = stored['fixation']['pushes']
    text = dump(result)
    if args.check:
        same = json.loads(text) == stored
        print('stored JSON %s the fresh recount' % ('equals' if same else 'DIFFERS FROM'))
        if not same:
            for key in sorted(set(stored) | set(result)):
                if json.loads(dump(result.get(key))) != stored.get(key):
                    print('  differs:', key)
        return 0 if same and result['all_checks_hold'] else 1
    sys.stdout.write(text)
    if args.write:
        OUTPUT.write_bytes(text.encode('utf-8'))
    return 0 if result['all_checks_hold'] else 1


if __name__ == '__main__':
    sys.exit(main())
