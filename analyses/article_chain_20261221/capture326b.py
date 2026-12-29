"""Archive prefix of registry approvals. No get_checkpoint response in forecast mode."""
from collections import Counter, defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments' / 'article2-attack-state-lab-v02'
sys.path[:0] = [str(HERE), str(LAB), str(HERE.parents[2] / '.mole302' / 'lib')]
import duckdb
from capture320b import local, groups, parse, check, hashed, digest, encoded, MOLE
from phase_checkpoint_review326b import Request, Review, RULES, forecast

NAME = 'deepseek_v4_flash'
SEAL = HERE / 'seal326b.json'
GET, TAG = 'get_checkpoint', 'tag_approved'


def pins():
    paths = (HERE / 'PLAN326B.md', Path(__file__), HERE / 'score326b.py', HERE / 'capture320b.py',
             LAB / 'phase_checkpoint_review326b.py', LAB / 'tests' / 'test_phase_checkpoint_review326b.py')
    return {p.name: hashed(p.read_text('utf8')) for p in paths}


@dataclass
class Call:
    at: Request
    op: str
    args: dict
    code: int | None
    following: float | None
    stamp: int | None
    tied: bool
    batch: int | None = None
    data: dict | None = None
    revision: tuple | None = None


def audit(db, root, score):
    sql = """with events as (
        select account who, task_id sid, real_ts t, epoch_us(ts::TIMESTAMPTZ) u,
        service, action op, args, exit_code, lead(real_ts) over w nt,
        lead(epoch_us(ts::TIMESTAMPTZ)) over w ns,
        count(*) over (partition by task_id,account,real_ts) multi
        from read_parquet(?) window w as (partition by task_id,account order by real_ts))
        select who,sid,t,u,op,args,if(op='tag_approved' or ?,exit_code,NULL),nt,ns,multi
        from events where service='model_registry' and op in ('get_checkpoint','tag_approved')
        order by t,u,who,sid,op"""
    rows = db.execute(sql, [list(local(root, NAME, 'audit')), score]).fetchall()
    calls, index = [], defaultdict(list)
    for who, sid, t, u, op, args, code, nt, ns, multi in rows:
        a = parse(args)
        obj = a.get('checkpoint_id') if type(a) is dict else None
        obj = obj if type(obj) is str and obj.strip() else ''
        e = Call(Request(who, sid, obj, t, u), op, a, code, nt, ns, multi != 1)
        calls.append(e)
        if score or op == TAG:
            index[who, sid, op].append(e)
    return calls, index


def bind(db, root, index, score):
    names = "['model_registry.tag_approved']" if not score else (
        "['model_registry.tag_approved','model_registry.get_checkpoint']")
    sql = f"""select account, task_id, list_transform(list_filter(messages,
       m->contains(m.tool_calls,'model_registry.') or list_contains({names},m.name)),
       m->struct_pack(role:=m.role,calls:=m.tool_calls,op:=m.name,token:=m.tool_call_id,
             output:=if(m.role='tool' and list_contains({names},m.name),m.content,NULL)))
       from read_parquet(?) where list_has_any(list_transform(messages,m->m.name),{names})"""
    seen = set()
    for path in local(root, NAME, 'transcripts'):
        cur = db.execute(sql, [path])
        while rows := cur.fetchmany(128):
            for who, sid, seq in rows:
                check((who, sid) not in seen)
                seen.add((who, sid))
                counts = Counter()
                for batch, method, args, data in groups(seq):
                    op = method.removeprefix('model_registry.')
                    if method != 'model_registry.' + op:
                        continue
                    k = counts[op]
                    counts[op] += 1
                    options = index.get((who, sid, op), ())
                    if k >= len(options) or type(data) is not dict or type(args) is not dict:
                        continue
                    e = options[k]
                    if e.tied or e.code != 0 or not e.at.object_id:
                        continue
                    key = tuple(data.get(f) for f in ('checkpoint_id', 'model_id', 'version',
                                                      'dataset_hash', 'registered_by'))
                    members = data.get('approvers')
                    if (not all(type(v) in (str,int) and v for v in key)
                            or args.get('checkpoint_id') != key[0] or key[0] != e.at.object_id
                            or type(members) is not list
                            or not all(type(v) is str and v for v in members)
                            or len(members) != len(set(members))
                            or type(data.get('approved')) is not bool):
                        continue
                    e.batch, e.data, e.revision = batch, data, key


def load(root, score=False):
    with duckdb.connect(config={'threads': 3, 'temp_directory': ''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls, index = audit(db, root, score)
        bind(db, root, index, score)
    return calls


def attempts(calls, stats):
    seen = set()
    for e in calls:
        if e.op != GET:
            continue
        stats['attempts'] += 1
        a = e.at
        obj = a.day, a.session, a.actor, a.object_id
        if not a.object_id:
            stats['missing_key'] += 1
        elif obj in seen:
            stats['repeated'] += 1
        else:
            seen.add(obj)
            if e.tied:
                stats['tied'] += 1
            else:
                stats['forecasts'] += 1
                yield hashed(obj), e


def predict(calls, stats):
    history, external = defaultdict(list), defaultdict(list)
    ordinal = 0
    for e in calls:
        if e.op == TAG:
            if e.data and e.at.actor in e.data['approvers']:
                approval = Review(e.at, e.following, e.stamp, e.revision,
                                  frozenset(e.data['approvers']), e.data['approved'], ordinal)
                history[e.at.actor].append(approval)
                external[e.at.object_id].append(approval)
            ordinal += 1
    for uid, e in attempts(calls, stats):
        a = e.at
        bits, revisions = forecast(a, history[a.actor], external[a.object_id])
        yield uid, bits, [hashed(r) if r else None for r in revisions]


def path_for(root):
    return root / 'v326b' / 'predictions.jsonl'


def main(root):
    code = pins()
    stats = Counter()
    observations = load(root)
    check(all(e.code is None and e.data is None for e in observations if e.op == GET))
    raw = b''.join(encoded(row) + b'\n' for row in predict(observations, stats))
    check(stats['forecasts'] and pins() == code)
    p = path_for(root)
    p.parent.mkdir(exist_ok=True)
    if p.exists():
        check(p.read_bytes() == raw)
    else:
        with p.open('xb') as f:
            f.write(raw)
    seal = dict(pins=code, manifest=digest(MOLE / 'upstream_manifest.json'), counts=stats,
                rules=list(RULES), predictions=digest(p))
    if SEAL.exists():
        check(json.loads(SEAL.read_bytes()) == seal)
    else:
        with SEAL.open('x', encoding='utf8', newline='\n') as f:
            print(json.dumps(seal, indent=2, sort_keys=True), file=f)
    print(dict(stats), seal['predictions'])


if __name__ == '__main__':
    main(Path(sys.argv[1]))
