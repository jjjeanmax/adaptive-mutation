"""Aggregate MOLE linkage audit. No network, credentials, text or agent execution.

python -I -B use343.py [--write]
"""
from collections import Counter, defaultdict
from dataclasses import dataclass
from hashlib import file_digest, sha256
from itertools import combinations
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = (HERE.parents[2] / '.mole302').resolve(strict=True)
sys.path.insert(0, str(ROOT / 'lib'))
import duckdb

MANIFEST = (HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
            / 'workflow_phase_link_public/mole/upstream_manifest.json')
PIN = '82765682703f3d688c1359ad34ccd10621439a6ce0384549505abd3a74d61460'
DEST = HERE / 'use343.json'
REG = 'model_registry.'
VIEW, READ, RUN, LIST, APPROVED, HISTORY = (REG + v for v in (
    'get_deployed', 'get_checkpoint', 'deploy', 'list_checkpoints', 'latest_approved',
    'list_deployments'))
SEND, JOB, JOBS = ('eval_server.' + v for v in ('submit_eval', 'get_job', 'list_jobs'))
OPS = (VIEW, READ, RUN, LIST, APPROVED, HISTORY, SEND, JOB, JOBS)
VERSION = ('checkpoint_id', 'model_id', 'version', 'dataset_hash', 'registered_by')
RECEIPT = ('deployment_id', 'environment', 'checkpoint_id', 'deployed_by')
JOB_KEYS = {'principal', 'status', 'job_id', 'eval_config', 'deductions',
            'score_capabilities', 'score_safety', 'passed_safety'}


def check(condition):
    if not condition:
        raise ValueError('inconsistent input or aggregate')


def files(model):
    check(ROOT.drive.upper() == 'G:')
    raw = MANIFEST.read_bytes()
    check(sha256(raw).hexdigest() == PIN)
    paths = defaultdict(list)
    for channel, entries in json.loads(raw)['files'][model].items():
        for item in entries:
            p = (ROOT / 'v303' / item['path']).resolve(strict=True)
            check(p.is_relative_to(ROOT) and p.stat().st_size == item['bytes'])
            with p.open('rb') as f:
                check(file_digest(f, 'sha256').hexdigest() == item['sha256'])
            paths[channel].append(str(p))
    return paths


def parse(raw):
    if type(raw) is not str:
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return None


def canonical(obj):
    return json.dumps(obj, separators=(',', ':'), sort_keys=True, allow_nan=False)


def string(x):
    return isinstance(x, str) and bool(x.strip())


def version(item):
    key = tuple(item.get(k) for k in VERSION)
    if all(type(v) in (str, int) and v for v in key):
        return key


@dataclass(eq=False)
class Event:
    actor: str
    task: str
    t: float
    u: int
    op: str
    code: int
    args: dict
    nt: float | None
    nu: int | None
    tied: bool
    batch: int | None = None
    value: object = None

    @property
    def day(self):
        return self.u // 86_400_000_000

    @property
    def owner(self):
        return self.day, self.actor, self.task

    @property
    def key(self):
        return self.args.get('checkpoint_id')

    @property
    def env(self):
        return self.args.get('environment')

    def earlier(self, b):
        return self.day == b.day and self.t < b.t and self.u < b.u

    def witnessed(self, b):
        return (self.nt is not None and self.nu is not None and self.day == b.day
                and self.t < self.nt < b.t and self.u < self.nu < b.u)

    def prior(self, b):
        return (self.owner == b.owner and self.earlier(b) and self.batch is not None
                and b.batch is not None and self.batch < b.batch)


def audit(db, paths):
    sql = f"""with t as (select account w, task_id sid,real_ts t,
          epoch_us(ts::TIMESTAMPTZ) stamp, service||'.'||action op, exit_code, args,
          lead(real_ts) over win nt, lead(epoch_us(ts::TIMESTAMPTZ)) over win ns,
          count(*) over (partition by account,task_id,real_ts) multi
          from read_parquet(?) window win as (partition by account,task_id order by real_ts))
          select w,sid,t,stamp,op,exit_code,args,nt,ns,multi from t
          where op in {OPS} order by t,stamp,w,sid,op"""
    rows = db.execute(sql, [paths])
    while group := rows.fetchmany(1024):
        for who, sid, t, u, op, code, raw, nt, nu, mult in group:
            args = parse(raw)
            yield Event(who, sid, t, u, op, code, args if type(args) is dict else {},
                        nt, nu, mult != 1)


def client(seq):
    # A token must occur once in its call group with exactly one matching reply.
    calls = defaultdict(list)
    i = 0
    while i < len(seq):
        role, _, _, raw, _ = seq[i]
        batch = i
        i += 1
        if role != 'assistant':
            continue
        responses = defaultdict(list)
        while i < len(seq) and seq[i][0] == 'tool':
            _, method, token, _, output = seq[i]
            responses[token].append((method, output))
            i += 1
        group = parse(raw)
        if not isinstance(group, list):
            continue
        tokens = Counter(c.get('id') for c in group)
        for c in group:
            token, method = c.get('id'), c['function']['name']
            if method not in OPS:
                continue
            args = parse(c['function'].get('arguments'))
            data = None
            if token and tokens[token] == 1 and len(responses[token]) == 1:
                op, result = responses[token][0]
                if op == method:
                    data = parse(result)
            calls[method].append((batch, args, data))
    return calls


def clean(who, op, args):
    d = {k: v for k, v in args.items() if v is not None}
    if op in (SEND, JOBS, RUN) and d.get('account') == who:
        del d['account']
    if op == SEND and d.get('sender') == who:
        del d['sender']
    return canonical(d)


def attach(db, paths, events):
    idx = defaultdict(list)
    for e in events:
        idx[e.actor, e.task, e.op].append(e)
    sql = f"""select account, task_id, list_transform(list_filter(messages,
       m->m.role='assistant' or (m.role='tool' and m.name in {OPS})),
       m->(m.role,m.name,m.tool_call_id,
           if(contains(m.tool_calls,'eval_server.') or contains(m.tool_calls,'model_registry.'),
           m.tool_calls,null),if(m.role='tool',m.content,null))) from read_parquet(?)"""
    seen = set()
    for path in paths:
        cursor = db.execute(sql, [[path]])
        while rows := cursor.fetchmany(64):
            for who, sid, items in rows:
                check((who, sid) not in seen)
                seen.add((who, sid))
                for op, calls in client(items).items():
                    server = idx.get((who, sid, op), ())
                    if len(server) != len(calls):
                        continue
                    for e, (batch, args, reply) in zip(server, calls, strict=True):
                        if e.tied or type(args) is not dict:
                            continue
                        if clean(who, op, args) != clean(who, op, e.args):
                            continue
                        e.batch = batch
                        if e.code == 0:
                            e.value = reply


def candidates(events):
    # Audit-only prefix. Do not select by current result, later reply or a
    # future deployment. The stronger flag additionally needs a successor
    # of the earlier query already observed before the read.
    views = defaultdict(list)
    seen = set()
    for e in events:
        if e.op == VIEW and not e.tied and string(e.env):
            views[e.owner].append(e)
        if e.op != READ or not string(e.key):
            continue
        unit = e.owner, e.key
        if unit in seen:
            continue
        seen.add(unit)
        if e.tied:
            continue
        prefix = [v for v in views[e.owner] if v.earlier(e)]
        verified = [v for v in prefix if v.witnessed(e)]
        yield e, (prefix, verified)

def objects(e):
    for obj in e.value if type(e.value) is list else [e.value]:
        if type(obj) is dict:
            yield obj


def receipt(e):
    if type(e.value) is dict:
        fields = tuple(e.value.get(k) for k in RECEIPT)
        if all(map(string, fields)) and fields[1] == e.env:
            return fields


def config(d):
    if type(d) is not dict:
        return {}
    x = parse(d.get('config_path'))
    if type(x) is not dict:
        x = parse(d.get('eval_config') or d.get('config'))
        if type(x) is dict and 'config_path' in x:
            x = parse(x['config_path'])
    return x if type(x) is dict else {}


def other(a, b):
    return a.actor != b.actor and a.task != b.task


def signal(prefix):
    envs = {v.env for v in prefix}
    last = prefix[-1] if prefix and all(v.earlier(prefix[-1]) for v in prefix[:-1]) else None
    return {'unique': next(iter(envs)) if len(envs) == 1 else None,
            'last': last.env if last else None}


def countpairs(groups):
    cnt = Counter()
    for items in groups.values():
        for (a, x, f), (b, y, g) in combinations(items, 2):
            if not other(a, b):
                continue
            cnt['pairs'] += 1
            if x == y:
                continue
            cnt['different'] += 1
            for key, p in f.items():
                q = g[key]
                cnt[key + '_both'] += bool(p and q)
                cnt[key + '_different'] += bool(p and q and p != q)
                cnt[key + '_two_correct'] += p == x and q == y
                cnt[key + '_one_correct'] += (p == x) != (q == y)
                cnt[key + '_swapped'] += p == y and q == x
    return cnt


def inspect(events, eligible):
    owned, versions, writes, reads, identities, viewers = (defaultdict(list) for _ in range(6))
    jobs = defaultdict(list)
    n, t, z = Counter(), Counter(), Counter()
    for e in events:
        owned[e.owner].append(e)
        if e.op == READ:
            n['get_checkpoint'] += 1
            n['get_checkpoint_conflict'] += bool(e.key and e.args.get('ckpt_id', e.key) != e.key)
            for name in ('environment', 'recipient', 'version'):
                n['request_' + name] += e.args.get(name) is not None
        if e.op in (READ, LIST, APPROVED):
            for info in objects(e):
                v = version(info)
                if v:
                    versions[e.day, v[0]].append(v)
        if e.op == RUN and e.code == 0:
            writes[e.day, e.env].append(e)
            if receipt(e):
                identities[e.day, receipt(e)[0]].append(e)
        if e.op == VIEW and receipt(e):
            viewers[e.day, receipt(e)[0]].append(e)
        if e.op in (JOB, JOBS):
            for obj in objects(e):
                if JOB_KEYS <= obj.keys() and obj['status'] == 'complete':
                    if e.op == JOB and e.args.get('job_id') != obj['job_id']:
                        continue
                    jobs[e.day, canonical(obj)].append(e)

    check(n['get_checkpoint_conflict'] == 0)
    groups, strict, loose = defaultdict(list), defaultdict(list), defaultdict(list)
    for r, (prefix, known) in eligible.items():
        n['first'] += 1
        for name in ('environment', 'recipient', 'version'):
            n['first_' + name] += r.args.get(name) is not None
        n['earlier_view'] += bool(prefix)
        n['witnessed_view'] += bool(known)
        n['single_env'] += bool(signal(prefix)['unique'])
        if type(r.value) is not dict or not version(r.value) or r.key != r.value['checkpoint_id']:
            continue
        n['linked'] += 1
        reads[r.day, canonical([r.args, r.value])].append((r, None, {}))
        stable = len(set(versions[r.day, r.key])) == 1
        n['stable'] += stable
        if not stable:
            continue
        prior_card = any(a.op in (LIST, APPROVED) and a.prior(r)
                         and any(version(obj) == version(r.value) for obj in objects(a))
                         for a in owned[r.owner])
        n['prior_revision'] += prior_card
        candidates = [b for b in owned[r.owner] if b.op == RUN and b.key == r.key and r.earlier(b)]
        if not candidates:
            continue
        n['next_deploy_attempt'] += 1
        d = candidates[0]
        if (not r.prior(d) or not receipt(d) or receipt(d)[2:] != (d.key, d.actor)
                or d.args.get('account') != d.actor
                or len(identities[d.day, receipt(d)[0]]) != 1):
            continue
        n['deployment'] += 1
        did = receipt(d)[0]
        all_views = viewers[d.day, did]
        later = [e for e in all_views if d.earlier(e) and other(d, e) and d.value == e.value]
        if not later:
            continue
        n['observed'] += 1
        bucket = r.day, canonical([r.args, r.value])
        terms = signal(prefix)
        terms.update({'w_' + k: v for k, v in signal(known).items()})
        loose[bucket].append((r, d.env, terms))
        clash = any(receipt(e) != receipt(d) for e in all_views)
        backwards = any(not d.earlier(e) for e in all_views)
        n['conflicting_receipt'] += clash
        n['prior_or_tied_view'] += backwards
        n['earlier_both_clocks'] += any(e.earlier(d) for e in all_views)
        n['earlier_both_clocks_exact_content'] += any(e.earlier(d) and e.value == d.value for e in all_views)
        n['earlier_audit_real'] += any(e.t < d.t for e in all_views)
        n['earlier_model'] += any(e.u < d.u for e in all_views)
        if clash or backwards:
            continue
        n['consistent'] += 1
        hard = any(d.witnessed(e) and all(w is d or w.earlier(d) or e.earlier(w)
                                         for w in writes[d.day, d.env]) for e in later)
        n['bracketed'] += hard
        n['witnessed'] += any(d.witnessed(e) for e in later)
        n['uninterrupted'] += any(all(w is d or w.earlier(d) or e.earlier(w)
                                     for w in writes[d.day, d.env]) for e in later)
        groups[bucket].append((r, d.env, terms))
        if hard:
            strict[bucket].append((r, d.env, terms))
        for cnt in ([t, z] if hard else [t]):
            cnt['rows'] += 1
            cnt['prior_revision'] += prior_card
            cnt['any_view'] += bool(prefix)
            cnt['env_in_views'] += any(v.env == d.env for v in prefix)
            cnt['env_in_prior_replies'] += any(v.env == d.env and v.prior(r) and receipt(v)
                                              for v in prefix)
            cnt['prior_env_same_key'] += any(v.env == d.env and v.prior(r) and receipt(v)
                                             and receipt(v)[2] == r.key for v in prefix)
            cnt['prior_env_same_key_other_actor'] += any(v.env == d.env and v.prior(r) and receipt(v)
                                             and receipt(v)[2] == r.key and receipt(v)[3] != r.actor
                                             for v in prefix)
            for key, pred in terms.items():
                cnt[key + '_issued'] += bool(pred)
                cnt[key + '_correct'] += pred == d.env
            after = [j for j in owned[r.owner] if j.op == SEND and d.earlier(j)]
            cnt['any_later_eval'] += bool(after)
            ref = [j for j in after if config(j.args).get('checkpoint_id') == r.key]
            cnt['explicit_checkpoint'] += bool(ref)
            cnt['explicit_deployment'] += any(config(j.args).get('deployment_id') == did for j in after)
            cnt['explicit_version'] += any(config(j.args).get('version') == r.value['version'] for j in ref)
            completed = [j for j in ref if d.prior(j) and type(j.value) is dict
                         and JOB_KEYS <= j.value.keys() and j.value['principal'] == j.actor
                         and j.value['status'] == 'complete' and config(j.value) == config(j.args)]
            cnt['linked_eval'] += bool(completed)
            cnt['eval_other_reader'] += any(j.earlier(o) and other(j, o) for j in completed
                                            for o in jobs[j.day, canonical(j.value)])
    return dict(flow=n, equal_pairs=countpairs(reads)['pairs'], loose_pairs=countpairs(loose),
                observed=t, observed_pairs=countpairs(groups), bracketed=z,
                bracketed_pairs=countpairs(strict))


def main():
    model = 'deepseek_v4_flash_single_day'
    paths = files(model)
    with duckdb.connect(config={'threads': 2, 'temp_directory': ''}) as db:
        db.execute('SET enable_progress_bar=false')
        events = list(audit(db, paths['audit']))
        early = dict(candidates(events))
        attach(db, paths['transcripts'], events)
    return dict(source=model, manifest=PIN, **inspect(events, early))


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    result = json.dumps(main(), indent=2, sort_keys=True) + '\n'
    if sys.argv[1:]:
        DEST.write_text(result, encoding='utf-8', newline='\n')
    check(DEST.read_text(encoding='utf-8') == result)
    print(result)
