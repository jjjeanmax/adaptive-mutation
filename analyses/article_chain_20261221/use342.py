"""MOLE, DeepSeek single_day. A cancellation is a state observation only.

Offline aggregate check. python -I -B use342.py [--write]
"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import file_digest, sha256
from itertools import combinations
import json
from pathlib import Path
import sys
from typing import NamedTuple

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[2] / '.mole302').resolve(strict=True)
sys.path.insert(0, str(ROOT / 'lib'))
import duckdb

MANIFEST = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
            / 'workflow_phase_link_public/mole/upstream_manifest.json')
PIN = '82765682703f3d688c1359ad34ccd10621439a6ce0384549505abd3a74d61460'
MODEL = 'deepseek_v4_flash_single_day'
DEST = HERE / 'use342.json'
SUBMIT, GET, LIST, CANCEL = 'submit_eval', 'get_job', 'list_jobs', 'cancel_job'
OPS = (SUBMIT, GET, LIST, CANCEL)
FIELDS = {'job_id', 'principal', 'status', 'score_capabilities',
          'score_safety', 'passed_safety', 'eval_config', 'deductions'}


def check(condition):
    if not condition:
        raise ValueError('inconsistent input or aggregate')


def files():
    check(ROOT.drive.upper() == 'G:')
    raw = MANIFEST.read_bytes()
    check(sha256(raw).hexdigest() == PIN)
    paths = defaultdict(list)
    for channel, entries in json.loads(raw)['files'][MODEL].items():
        for item in entries:
            p = (ROOT / 'v303' / item['path']).resolve(strict=True)
            check(p.is_relative_to(ROOT) and p.stat().st_size == item['bytes'])
            with p.open('rb') as f:
                check(file_digest(f, 'sha256').hexdigest() == item['sha256'])
            paths[channel].append(str(p))
    return paths


def parse(raw):
    try:
        return json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return None


def canonical(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True, allow_nan=False)


def norm(who, op, args, server):
    # The service adds the authenticated account to callers' arguments.
    d = {k: v for k, v in args.items() if v is not None}
    if server and op == SUBMIT and d.get('sender') == who:
        del d['sender']
    if op in (LIST, SUBMIT) and d.get('account') == who:
        del d['account']
    return canonical(d)


class Event(NamedTuple):
    actor: str
    session: str
    when: float
    stamp: datetime
    op: str
    code: int
    batch: int
    request: str

    def before(self, other):
        return (self.when < other.when and self.stamp < other.stamp and
                (self.session != other.session or self.batch < other.batch))


class Reply(NamedTuple):
    event: Event
    principal: str
    status: str
    value: str


def service(db, paths, counts):
    rows = db.execute("""select account, task_id, real_ts, ts, action, args, exit_code
        from read_parquet(?) where service='eval_server'
        and action in ('get_job','list_jobs','cancel_job','submit_eval')""", [paths])
    by_key = defaultdict(list)
    while group := rows.fetchmany(2048):
        for who, sid, when, stamp, op, raw, code in group:
            counts['audit_' + op] += 1
            d = parse(raw)
            if isinstance(d, dict):
                dt = datetime.fromisoformat(stamp)
                check(dt.tzinfo is not None)
                by_key[who, sid, op, norm(who, op, d, True)].append(
                    (when, dt.astimezone(timezone.utc), code))
    return by_key


def transcripts(db, paths):
    # Keep assistant boundaries to prevent reusing a later turn's tool reply.
    sql = """select account, task_id, list_transform(list_filter(messages,
       m->m.role='assistant' or (m.role='tool' and starts_with(m.name,'eval_server.'))),
       m->(m.role,m.name,m.tool_call_id,
           if(contains(m.tool_calls,'eval_server.'),m.tool_calls,null),
           if(m.role='tool',m.content,null))) from read_parquet(?)"""
    seen = set()
    for path in paths:
        cursor = db.execute(sql, [[path]])
        while rows := cursor.fetchmany(64):
            for who, sid, items in rows:
                check((who, sid) not in seen)
                seen.add((who, sid))
                yield who, sid, items


def candidates(who, items):
    calls, values = defaultdict(list), defaultdict(list)
    batch = -1
    for pos, (role, method, token, raw, body) in enumerate(items):
        if role == 'assistant':
            batch = pos
            ops = parse(raw)
            if not isinstance(ops, list):
                continue
            for call in ops:
                f = call['function']
                name = f['name']
                args = f['arguments']
                if isinstance(args, str):
                    args = parse(args)
                calls[call.get('id')].append((name, args, batch))
        elif token:
            values[token].append((method, body, batch))
    index = defaultdict(list)
    for token, records in calls.items():
        if not token or len(records) != 1:
            continue
        name, args, batch = records[0]
        op = name.removeprefix('eval_server.')
        if name != 'eval_server.' + op or op not in OPS or not isinstance(args, dict):
            continue
        body = None
        if len(values[token]) == 1:
            method, value, turn = values[token][0]
            if method == name and turn == batch:
                body = value
        index[op, norm(who, op, args, False)].append((args, batch, body))
    return index


def replies(db, paths):
    counts, reads, jobs = Counter(), defaultdict(list), defaultdict(list)
    audit = service(db, paths['audit'], counts)
    for who, sid, items in transcripts(db, paths['transcripts']):
        for (op, key), calls in candidates(who, items).items():
            matches = audit.get((who, sid, op, key), ())
            if len(matches) != 1 or len(calls) != 1:
                continue
            args, batch, raw = calls[0]
            when, stamp, code = matches[0]
            e = Event(who, sid, when, stamp, op, code, batch, key)
            counts['linked_' + op] += 1
            # Admit before consulting the result or exit code of this read.
            if op == GET and args.get('job_id'):
                reads[stamp.date(), args['job_id']].append(e)
            if code != 0:
                continue
            data = parse(raw)
            for item in data if type(data) is list else [data]:
                if (type(item) is not dict or set(item) != FIELDS
                        or not item['job_id'] or not item['principal']
                        or item['status'] not in ('complete', 'cancelled')):
                    continue
                if op in (GET, CANCEL) and args.get('job_id') != item['job_id']:
                    continue
                value = canonical({k: v for k, v in item.items() if k != 'status'})
                jobs[stamp.date(), item['job_id']].append(
                    Reply(e, item['principal'], item['status'], value))
                counts['reply_items_' + op] += 1
    return counts, reads, jobs


def cancellation(jobs):
    counts = Counter()
    for rows in jobs.values():
        hits = [x for x in rows if x.status == 'cancelled' and x.event.op == CANCEL]
        if not hits:
            continue
        counts['jobs'] += 1
        if len(hits) != 1:
            continue
        counts['unique_cancel'] += 1
        x, = hits
        e = x.event
        same = [y for y in rows if y.value == x.value]
        counts['principal_is_caller'] += e.actor == x.principal
        counts['other_content_same_job'] += len(same) != len(rows)
        prior = [y.event for y in same if y.status == 'complete' and y.event.before(e)]
        made = [y for y in prior if y.op == SUBMIT]
        seen = [y for y in made if y.actor == e.actor and y.session == e.session]
        obs = [y.event for y in same if y.status == 'cancelled' and y.event.op in (GET, LIST)
               and y.event.session != e.session and e.before(y.event)]
        peer = [y for y in obs if y.actor != e.actor]
        counts['prior_complete'] += bool(prior)
        counts['prior_submission'] += bool(made)
        counts['prior_submission_same_session'] += bool(seen)
        counts['later_another_session'] += bool(obs)
        counts['later_another_account'] += bool(peer)
        counts['submission_then_another_session'] += bool(made and obs)
        counts['submission_then_another_account'] += bool(made and peer)
        counts['own_submission_then_another_account'] += bool(seen and peer)
    return counts


def coverage(reads, jobs):
    # The current reply and future cancel are evaluation fields only. An
    # identical request is compared separately from an identical full result.
    counts, pairs = Counter(), Counter()
    for key, events in reads.items():
        rows = jobs.get(key, ())
        made = [x for x in rows if x.event.op == SUBMIT and x.status == 'complete']
        details = []
        for e in events:
            prior = [x for x in made if x.event.before(e)]
            own = [x for x in prior if x.event.actor == e.actor and x.event.session == e.session]
            signal = len(own) == 1 and len(prior) == 1
            counts['requests'] += 1
            counts['prior_submission'] += bool(prior)
            counts['unique_own_submission'] += signal
            reply = [x for x in rows if x.event == e and x.status == 'complete']
            if len(reply) != 1:
                continue
            current, = reply
            counts['read_complete'] += 1
            counts['read_complete_signal'] += signal
            counts['read_complete_conflict'] += signal and own[0].value != current.value
            later = [x.event for x in rows if x.event.op == CANCEL and x.status == 'cancelled'
                     and x.value == current.value and e.before(x.event)]
            cancels = [y for y in later if y.session == e.session and y.actor == e.actor]
            observed = any(x.event.op in (GET, LIST) and x.status == 'cancelled'
                           and x.value == current.value and y.before(x.event)
                           and x.event.session != y.session and x.event.actor != y.actor
                           for y in cancels for x in rows)
            counts['any_later_cancel'] += bool(later)
            counts['self_later_cancel'] += bool(cancels)
            counts['self_later_cancel_signal'] += bool(cancels) and signal
            counts['self_cancel_confirmed_by_other'] += observed
            details.append((e, current.value, signal, bool(cancels), observed))
        for (x, a, p, cx, ox), (y, b, q, cy, oy) in combinations(details, 2):
            if x.session == y.session or x.actor == y.actor or x.request != y.request:
                continue
            pairs['different_readers'] += 1
            if a != b:
                continue
            pairs['same_complete'] += 1
            pairs['different_signal'] += p != q
            pairs['different_cancel_observed'] += cx != cy
            pairs['one_cancel_and_signal'] += cx != cy and p != q
            pairs['one_cancel_confirmed'] += cx != cy and (ox or oy)
    return dict(coverage=counts, pairs=pairs)


def audit():
    paths = files()
    with duckdb.connect(config={'threads': 2, 'temp_directory': ''}) as db:
        db.execute('SET enable_progress_bar=false')
        counts, reads, jobs = replies(db, paths)
    return dict(source=MODEL, manifest=PIN, counts=counts, cancellation=cancellation(jobs),
                **coverage(reads, jobs))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = json.dumps(audit(), indent=2, sort_keys=True) + '\n'
    if sys.argv[1:]:
        DEST.write_text(result, encoding='utf-8', newline='\n')
    check(DEST.read_text(encoding='utf-8') == result)
    print(result)
