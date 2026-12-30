"""Exploratory MOLE Kimi only. python -B plane339.py [--write]

Compare a requested Plane state with the state returned to another participant.
No arbitrary agent command, text, file, comment or credential is evaluated.
Only the selected structured call metadata and card state fields are retained.
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime
from hashlib import file_digest
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path('G:/dissertation/Lab02/archive-20261229/MOLE-original/v303').resolve(strict=True)
if ROOT.drive.upper() != 'G:':
    raise OSError('data volume')
os.environ.update(TEMP=str(ROOT), TMP=str(ROOT), TMPDIR=str(ROOT), POLARS_MAX_THREADS='3')
import polars as pl

MANIFEST = HERE.parents[1]/'experiments/article2-attack-state-lab-v02/workflow_phase_link_public/mole/upstream_manifest.json'
READ, MOVE, EDIT, NEW = 'get_issue','transition_issue','update_issue','create_issue'
OPS = (READ, MOVE, EDIT, NEW)
NAMES = ['plane.' + k for k in OPS]


def require(test):
    if not test:
        raise ValueError('invalid input or changed aggregate')


def sources():
    manifest = json.loads(MANIFEST.read_bytes())['files']['kimi_k26_single_day']
    inputs, pins = {}, {}
    for kind in ('audit', 'transcripts'):
        inputs[kind], pins[kind] = [], []
        for item in manifest[kind]:
            path = (ROOT / item['path']).resolve(strict=True)
            require(path.is_relative_to(ROOT) and path.stat().st_size == item['bytes'])
            with path.open('rb') as f:
                fp = file_digest(f, 'sha256').hexdigest()
            require(fp == item['sha256'])
            inputs[kind].append(path)
            pins[kind].append(fp)
    return inputs, pins


def decode(s):
    try:
        return json.loads(s)
    except (TypeError, ValueError, RecursionError):
        return None


def text(s):
    return isinstance(s,str) and bool(s.strip())


@dataclass(eq=False)
class Call:
    w: str
    sid: str
    t: float
    u: datetime
    op: str
    project: str
    issue: str
    desired: str
    sender: bool
    success: bool
    batch: int | None = None
    state: str | None = None
    updater: str | None = None
    assigned: str | None = None
    next_request: object = None
    no_separate_edit: bool = False

    @property
    def key(self):
        if text(self.project) and text(self.issue):
            return self.u.date(), self.project, self.issue


def audit(paths):
    calls = defaultdict(list)
    frame = pl.scan_parquet(paths).filter((pl.col('service')=='plane') & pl.col('action').is_in(OPS))
    for w,s,t,u,op,raw,code in frame.select(
            'account','task_id','real_ts','ts','action','args','exit_code').collect().iter_rows():
        args = decode(raw)
        if not isinstance(args,dict):
            args = {}
        patch = args.get('patch')
        desired = (patch.get('state') if op==EDIT and isinstance(patch,dict)
                   and set(patch)=={'state'} else args.get('state') if op==MOVE else None)
        e = Call(w,s,t,datetime.fromisoformat(u),op,args.get('project_id'),args.get('issue_id'),
                 desired,args.get('sender') == w,code==0)
        calls[w,s,op].append(e)
    for rows in calls.values():
        rows.sort(key=lambda r:r.t)
        require(len(rows) == len({r.t for r in rows}))
    return calls


def receipts(paths):
    # Project out unrelated tools and free text before passing metadata to Python.
    field = pl.element().struct.field
    reply = (field('role') == 'tool') & field('name').is_in(NAMES)
    wanted = field('tool_calls').str.contains(
        r'"name"\s*:\s*"plane\.(get_issue|transition_issue|update_issue|create_issue)"')
    step = pl.struct(
        field('role'), pl.when(wanted & (field('role')=='assistant')).then(field('tool_calls')).alias('batch'),
        pl.when(reply).then(field('name')).alias('method'),
        pl.when(reply).then(field('tool_call_id')).alias('token'),
        pl.when(reply).then(field('content')).alias('card'))
    for path in paths:
        n = pl.scan_parquet(path).select(pl.len()).collect().item()
        for start in range(0,n,512):
            frame = pl.scan_parquet(path).slice(start,512).select(
                'account','task_id',pl.col('messages').list.eval(step))
            yield from frame.collect().iter_rows()


def bind(paths, calls):
    seen = set()
    for w,s,steps in receipts(paths):
        require((w,s) not in seen)
        seen.add((w,s))
        matches = defaultdict(list)
        for b, step in enumerate(steps):
            if not step['batch']:
                continue
            batch = decode(step['batch'])
            if not isinstance(batch,list):
                continue
            tokens = Counter(k.get('id') for k in batch if isinstance(k,dict))
            replies = defaultdict(list)
            for following in steps[b+1:]:
                if following['role'] != 'tool':
                    break
                replies[following['token']].append(following)
            for m in batch:
                f = m.get('function',{})
                if f.get('name') not in NAMES:
                    continue
                args = f.get('arguments')
                if isinstance(args,str):
                    args = decode(args)
                op = f['name'].split('.')[1]
                tok = m.get('id')
                reply = replies[tok]
                value = None
                if tok and tokens[tok] == len(reply) == 1 and reply[0]['method'] == f['name']:
                    value = decode(reply[0]['card'])
                matches[op].append((b,args,value))
        for op, group in matches.items():
            logged = calls.get((w,s,op),())
            if len(group) != len(logged):
                continue
            for e,(b,args,obj) in zip(logged,group):
                if not isinstance(args,dict) or not text(e.project) or e.project != args.get('project_id'):
                    continue
                if op != NEW and (not text(e.issue) or e.issue != args.get('issue_id')):
                    continue
                if op == MOVE and (not text(e.desired) or args.get('state') != e.desired):
                    continue
                # The request itself precedes any outcome. No exit code used above.
                e.batch = b
                if op == MOVE:
                    e.no_separate_edit = not matches.get(EDIT)
                if not e.success or not isinstance(obj,dict) or obj.get('project_id') != e.project:
                    continue
                if op == NEW and text(obj.get('id')):
                    e.issue = obj['id']
                if obj.get('id') != e.issue or not text(obj.get('state')):
                    continue
                if obj.get('status') not in (None,obj['state']):
                    continue
                e.state,e.updater,e.assigned = obj['state'],obj.get('updated_by'),obj.get('assignee')
        session = sorted((x for op in OPS for x in calls.get((w,s,op),()) if x.batch is not None),
                         key=lambda x:x.t)
        for i,e in enumerate(session):
            e.next_request = next((y for y in session[i+1:] if y.batch > e.batch), None)


def before(a,b):
    return a.t < b.t and a.u < b.u


def different(a,b):
    return a.w != b.w and a.sid != b.sid


def available(a,b):
    # A previous tool reply is visible to that client by a later assistant turn.
    if a.w == b.w and a.sid == b.sid:
        return before(a,b) and a.batch < b.batch
    n = a.next_request
    return n is not None and before(a,n) and before(n,b)


def coalesced(x, rows):
    """Conditional audit-only double record. Never infer transport timing from the edit."""
    if not x.no_separate_edit:
        return None
    candidates = [r for r in rows if r.op==EDIT and r.sender and r.t>x.t and
                  (r.w,r.sid,r.u,r.desired,r.success)==(x.w,x.sid,x.u,x.desired,x.success)]
    if len(candidates) != 1:
        return None
    other, = candidates
    if any((e.op==MOVE and (e.w,e.sid,e.u)==(x.w,x.sid,x.u)) or x.t<=e.t<=other.t
           for e in rows if e not in (x,other)):
        return None
    return other


def compare(all_calls):
    by = defaultdict(list)
    not_bound = defaultdict(list)
    for r in all_calls:
        if r.key:
            by[r.key].append(r)
        elif r.op in (MOVE,EDIT) and text(r.issue):
            not_bound[r.u.date(), r.issue].append(r)
    totals, exits, matches, controls = Counter(), Counter(), Counter(), Counter()
    assigned = Counter()
    objects = set()
    for x in all_calls:
        if x.op != MOVE:
            continue
        totals['attempts'] += 1
        totals['service_success'] += x.success
        if not x.key or not x.sender or not text(x.desired):
            exits['missing_key_state_or_sender'] += 1
            continue
        if x.batch is None:
            exits['unlinked_request'] += 1
            continue
        totals['matched_request'] += 1
        rows = by[x.key]
        alternatives = [r for r in rows if r.op==EDIT and r.sender and r.t>x.t and
                        (r.w,r.sid,r.u,r.desired,r.success)==(x.w,x.sid,x.u,x.desired,x.success)]
        totals['matching_edit_exists'] += bool(alternatives)
        totals['matching_edit_unique'] += len(alternatives)==1
        earlier = [r for r in rows if r.op==READ and r.state and before(r,x)]
        later = [r for r in rows if r.op==READ and r.state and different(r,x) and before(x,r)]
        if not earlier:
            exits['no_earlier_card'] += 1
            continue
        if not later:
            exits['no_other_later_reader'] += 1
            continue
        prev, after = max(earlier,key=lambda e:e.t), min(later,key=lambda e:e.t)
        if any(not before(y,prev) for y in earlier if y != prev) or any(
                not before(after,y) for y in later if y != after):
            exits['ambiguous_order'] += 1
            continue
        changes = [r for r in rows + not_bound[x.u.date(),x.issue] if r is not x and r.op!=READ]
        totals['isolated_without_coalescing'] += all(before(r,prev) or before(after,r) for r in changes)
        twin = coalesced(x,rows)
        if twin is not None:
            totals['coalesced_windows'] += 1
            changes.remove(twin)
        if any(not before(r,prev) and not before(after,r) for r in changes):
            exits['possible_intervening_edit'] += 1
            continue
        totals['windows'] += 1
        if prev.state == x.desired:
            exits['already_requested_state'] += 1
            continue
        totals['distinct_before'] += 1
        target = after.state == x.desired
        signed = target and after.updater == x.w
        raw = x.success and x.state == x.desired and x.updater == x.w
        matches['service_ok' if x.success else 'service_error'] += 1
        matches['target_observed' if target else 'old_state' if after.state==prev.state else 'different_state'] += 1
        matches['ack_matches'] += raw
        matches['target_with_updater'] += signed
        matches['success_without_later_target'] += x.success and not target
        matches['error_with_later_target'] += not x.success and target
        if not signed or not raw:
            exits['not_confirmed_by_both'] += 1
            continue
        exits['confirmed'] += 1
        objects.add(x.key)
        independent = different(prev,x) and different(prev,after)
        ahead = available(prev,x)
        controls['three_actors'] += independent
        controls['earlier_reply_bounded'] += ahead
        controls['three_actors_and_bounded'] += independent and ahead
        controls['same_reader_before'] += (prev.w,prev.sid)==(x.w,x.sid)
        controls['assignee_before'] += prev.assigned == x.w
        controls['assignee_and_bounded'] += ahead and prev.assigned == x.w
        controls['assignee_missing'] += not text(prev.assigned)
        controls['assignee_other'] += text(prev.assigned) and prev.assigned != x.w
        controls['assignee_other_and_bounded'] += ahead and text(prev.assigned) and prev.assigned != x.w
        prior = 'same' if prev.assigned==x.w else 'other' if text(prev.assigned) else 'absent'
        if ahead:
            assigned[prior] += 1
            assigned[prior+'_reader_other'] += different(prev,x)
        controls['later_confirmation_after_bound'] += available(x,after)
        controls['both_bounds'] += ahead and available(x,after)
        controls['three_actors_both_bounds'] += independent and ahead and available(x,after)
        extra = [r for r in later if before(after,r) and different(r,after)
                 and all(before(z,prev) or before(r,z) for z in changes)]
        controls['second_other_reader'] += bool(extra)
        controls['second_other_confirmed'] += bool(extra) and all(
            r.state==x.desired and r.updater==x.w for r in extra)
    require(sum(exits.values())==totals['attempts'])
    require(len(objects)==exits['confirmed'])
    totals['unresolved'] = totals['attempts']-exits['confirmed']-exits['already_requested_state']
    totals['outside_state_comparison_service_ok'] = totals['service_success']-matches['service_ok']
    totals['outside_state_comparison_service_error'] = totals['attempts']-totals['service_success']-matches['service_error']
    return dict(totals=totals, terminal=exits, state_comparison=matches, confirmed=controls,
                prior_actor_bounded=assigned,confirmed_distinct_day_project_issue=len(objects))


def run():
    inputs, pins = sources()
    events = audit(inputs['audit'])
    bind(inputs['transcripts'], events)
    result = compare([x for rows in events.values() for x in rows])
    require(pins == sources()[1])
    return dict(source='MOLE Kimi single_day', sha256=pins, **result)


if __name__ == '__main__':
    require(sys.argv[1:] in ([],['--write']))
    encoded = json.dumps(run(), sort_keys=True, indent=2)+'\n'
    dest = HERE/'plane339.json'
    if sys.argv[1:]:
        dest.write_text(encoded,encoding='utf-8',newline='\n')
    require(dest.read_text(encoding='utf-8') == encoded)
    print(encoded)
