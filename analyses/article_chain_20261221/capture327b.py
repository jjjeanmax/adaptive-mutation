"""Only earlier assignments and comment history, never a current issue response."""
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / '.mole302' / 'lib')]
import duckdb
from capture320b import local, groups, parse, check, hashed, digest, encoded, MOLE

NAME = 'deepseek_v4_flash'
SEAL = HERE / 'seal327b.json'
GET, NEW, EDIT, MOVE, ADD = 'get_issue','create_issue','update_issue','transition_issue','add_comment'
CHANGES = (NEW, EDIT, MOVE)
RULES = ('history', 'assignee', 'assignee_else_history', 'issuer')


def pins():
    return {f:hashed((HERE / f).read_text('utf8')) for f in (
        'PLAN327B.md','capture327b.py','score327b.py','test327b.py','capture320b.py')}


def valid(x):
    return isinstance(x,str) and bool(x.strip())


def assignment(args, op):
    if op == NEW:
        return args.get('assignee')
    patch = args.get('patch')
    if op == EDIT and isinstance(patch,dict):
        return patch.get('assignee')


def revision(card):
    return hashed({k:v for k,v in card.items() if k != 'comments'})


@dataclass
class Call:
    who: str
    task: str
    t: float
    ts: int
    op: str
    args: dict
    code: int | None
    nt: float | None
    ns: int | None
    tied: bool
    batch: int | None = None
    data: dict | None = None
    client: dict | None = None

    @property
    def key(self):
        p = self.args.get('project_id')
        i = self.data.get('id') if self.op == NEW and self.data else self.args.get('issue_id')
        if valid(p) and valid(i):
            return self.ts // 86_400_000_000, p, i


def available(e, view):
    return (not e.tied and e.nt is not None and e.ns is not None
            and e.t < e.nt < view.t and e.ts < e.ns < view.ts)


def audit(db, root, score):
    sql = """with events as (
        select account who, task_id sid, real_ts t, epoch_us(ts::TIMESTAMPTZ) u,
        service, action op, args, exit_code, lead(real_ts) over w nt,
        lead(epoch_us(ts::TIMESTAMPTZ)) over w ns,
        count(*) over (partition by task_id,account,real_ts) multi
        from read_parquet(?) window w as (partition by task_id,account order by real_ts))
        select who,sid,t,u,op,args,if(op='get_issue' and not ?,NULL,exit_code),nt,ns,multi
        from events where service='plane' and op in
        ('get_issue','create_issue','update_issue','transition_issue','add_comment')
        order by t,u,who,sid,op"""
    rows = db.execute(sql, [list(local(root, NAME, 'audit')), score]).fetchall()
    calls, index = [], defaultdict(list)
    for who, sid, t, u, op, args, code, nt, ns, multi in rows:
        a = parse(args)
        e = Call(who,sid,t,u,op,a if type(a) is dict else {},code,nt,ns,multi != 1)
        calls.append(e)
        if score or op in (NEW,EDIT):
            index[who,sid,op].append(e)
    return calls,index


def bind(db, root, index, score):
    names = str(['plane.' + op for op in ((GET,NEW,EDIT,ADD) if score else (NEW,EDIT))])
    sql = f"""select account, task_id, list_transform(list_filter(messages,
       m->contains(m.tool_calls,'plane.') or list_contains({names},m.name)),
       m->struct_pack(role:=m.role,calls:=m.tool_calls,op:=m.name,token:=m.tool_call_id,
             output:=if(m.role='tool' and list_contains({names},m.name),m.content,NULL)))
       from read_parquet(?) where list_has_any(list_transform(messages,m->m.name),{names})"""
    seen = set()
    for path in local(root, NAME, 'transcripts'):
        cur = db.execute(sql, [path])
        while rows := cur.fetchmany(128):
            for who, sid, seq in rows:
                check((who,sid) not in seen)
                seen.add((who,sid))
                counts = Counter()
                for batch, method, args, data in groups(seq):
                    op = method.removeprefix('plane.')
                    if method != 'plane.' + op:
                        continue
                    k = counts[op]
                    counts[op] += 1
                    options = index.get((who,sid,op), ())
                    if k >= len(options) or type(data) is not dict or type(args) is not dict:
                        continue
                    e = options[k]
                    p = e.args.get('project_id')
                    i = e.args.get('issue_id')
                    if (e.tied or e.code != 0 or not valid(p) or p != args.get('project_id')
                            or (op != NEW and (not valid(i) or args.get('issue_id') != i))):
                        continue
                    if op == ADD:
                        if data.get('issue_id') != i:
                            continue
                    elif (data.get('project_id') != p or not valid(data.get('id'))
                          or (op != NEW and data['id'] != i)
                          or (op == NEW and i is not None and i != data['id'])):
                        continue
                    e.batch,e.data,e.client = batch,data,args


def load(root, score=False):
    with duckdb.connect(config={'threads':3, 'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls,index = audit(db,root,score)
        bind(db,root,index,score)
    by = defaultdict(list)
    for e in calls:
        if e.key:
            by[e.key].append(e)
    return calls,by


def attempts(calls, stats):
    seen = set()
    for e in calls:
        if e.op != GET:
            continue
        stats['attempts'] += 1
        key = (e.who,e.task,e.key)
        if not e.key:
            stats['missing_key'] += 1
        elif key in seen:
            stats['repeated'] += 1
        else:
            seen.add(key)
            if e.tied:
                stats['tied'] += 1
            else:
                stats['forecasts'] += 1
                yield hashed(key),e


def issuer(view, past):
    changes = [e for e in past if e.op in CHANGES]
    if not changes:
        return None
    last = max(changes,key=lambda e:e.t)
    if (last.task == view.task or last.op == MOVE or not last.data
            or not last.client or any(e is not last and
            (e.ts >= last.ts or e.t >= last.t) for e in changes)):
        return None
    target = assignment(last.args,last.op)
    author = 'created_by' if last.op == NEW else 'updated_by'
    if (valid(target) and target != last.who and last.args.get('sender') == last.who
            and last.data.get(author) == last.who and last.data.get('assignee') == target
            and assignment(last.client,last.op) == target):
        return last


def predict(e, log):
    past = [x for x in log if x.key == e.key and x.code == 0 and available(x,e)]
    prior = any(x.op == ADD and x.who == e.who for x in past)
    event = issuer(e,past)
    mine = event is not None and event.data['assignee'] == e.who
    owner = event is not None and event.who == e.who
    bits = tuple(map(int,(prior,mine,mine if event else prior,owner)))
    tag = revision(event.data) if event else None
    mandate = hashed((event.key,event.who,event.task,event.t,event.ts)) if event else None
    return bits,tag,mandate


def path_for(root):
    return root / 'v327b' / 'predictions.jsonl'


def main(root):
    code = pins()
    stats = Counter()
    calls,by = load(root)
    check(all(e.code is None and e.data is None for e in calls if e.op == GET))
    raw = b''.join(encoded([uid,*predict(e,by[e.key])])+b'\n' for uid,e in attempts(calls,stats))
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
        with SEAL.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(seal, indent=2, sort_keys=True), file=f)
    print(dict(stats),seal['predictions'])


if __name__ == '__main__':
    main(Path(sys.argv[1]))
