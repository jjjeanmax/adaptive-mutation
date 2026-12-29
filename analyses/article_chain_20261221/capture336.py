"""Passive workflow prediction, 336. Only development uses outcomes in this program."""
from collections import defaultdict, Counter
from dataclasses import dataclass
import json
import os
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1]/'experiments'/'article2-attack-state-lab-v02'
ROOT = (HERE.parents[2]/'.mole302').resolve(strict=True)
DEST = Path('G:/dissertation/Lab02/series336').resolve(strict=True)
if ROOT.drive.upper()!='G:' or DEST.drive.upper()!='G:':
    raise OSError('data volume')
os.environ.update(TEMP=str(DEST),TMP=str(DEST),TMPDIR=str(DEST))
sys.path[:0] = [str(HERE),str(ROOT/'lib'),str(LAB)]
import duckdb
from capture320b import encoded, hashed, check, digest, local, parse, groups, MOLE, NAMES
import phase_registry_next_action as model

DEV = 'kimi_k26'
EVAL = NAMES[:3]
GET, TAG, RUN, VIEW = 'get_checkpoint', model.APPROVE, model.DEPLOY, model.STATUS
BIND = (GET,TAG,RUN,VIEW)
AUDIT = tuple(sorted(set(model.FEATURES+(GET,'ensure_checkpoint','register_checkpoint'))))
SEAL = HERE/'seal336.json'


def pins():
    paths = [HERE/f for f in ('PLAN336.md','capture320b.py','capture336.py','score336.py')]
    main = Path(model.__file__)
    paths += [MOLE/'upstream_manifest.json',main,main.parent/'tests'/('test_'+main.name)]
    return {p.name:hashed(p.read_text('utf8')) for p in paths}


def token(v):
    return type(v) is str and bool(v.strip())


def obj(args):
    a = args.get('checkpoint_id')
    if not token(a) or args.get('ckpt_id',a)!=a:
        return None
    return a


@dataclass
class Call:
    user: str
    task: str
    t: float
    s: int
    op: str
    args: dict
    code: int | None
    nt: float | None
    ns: int | None
    tied: bool
    batch: int | None = None
    data: dict | None = None

    @property
    def day(self):
        return self.s//86_400_000_000

    @property
    def owner(self):
        return self.day,self.user,self.task

    @property
    def key(self):
        return obj(self.args)

    @property
    def uid(self):
        return hashed([*self.owner,self.key])


def audit(db,name,labels):
    # The outcome-free projection cannot read any exit code. Non-GET arguments
    # are not passed to Python, even for calls that precede an attempt.
    files = list(local(ROOT,name,'audit'))
    sql = f"""with events as (
        select account who, task_id sid, real_ts t, epoch_us(ts::TIMESTAMPTZ) u,
        service, action op, {"args, exit_code" if labels else "if(action='get_checkpoint',args,NULL) args, NULL exit_code"},
        lead(real_ts) over w nt, lead(epoch_us(ts::TIMESTAMPTZ)) over w ns,
        count(*) over (partition by task_id,account,real_ts) multi
        from read_parquet(?) window w as (partition by task_id,account order by real_ts))
        select who,sid,t,u,op,args,exit_code,nt,ns,multi from events
        where service='model_registry' and op in {AUDIT}
        order by t,u,who,sid,op"""
    calls = []
    for user,task,t,s,op,args,code,nt,ns,multi in db.execute(sql,[files]).fetchall():
        data = parse(args)
        e = Call(user,task,t,s,op,data if type(data) is dict else {},code,nt,ns,multi!=1)
        if not labels:
            check(e.code is None and (op==GET or not e.args))
        calls.append(e)
    return calls


def attempts(calls,stats):
    seen = set()
    for e in calls:
        if e.op!=GET:
            continue
        stats['attempts']+=1
        if not e.key:
            stats['missing_key']+=1
        elif e.uid in seen:
            stats['repeat']+=1
        else:
            seen.add(e.uid)
            if e.tied:
                stats['tied']+=1
            else:
                stats['forecasts']+=1
                yield e


def prefixes(calls):
    history = defaultdict(list)
    for e in calls:
        if e.op in model.FEATURES and not e.tied:
            history[e.owner].append(model.Past(e.op,e.t,e.s,e.nt,e.ns))
        if e.op==GET:
            yield e,tuple(history[e.owner])


def collect(name,table=None):
    counts = Counter()
    with duckdb.connect(config={'threads':3,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls = audit(db,name,False)
    keep = {id(e) for e in attempts(calls,counts)}
    rows = {}
    for e,history in prefixes(calls):
        if id(e) in keep:
            rows[e.uid] = (model.pattern(model.features(history,e.t,e.s)) if table is None
                           else model.predict(history,e.t,e.s,table))
    check(len(rows)==counts['forecasts'])
    return rows,counts


def bind(db,name,calls):
    index = defaultdict(list)
    for e in calls:
        if e.op in BIND:
            index[e.user,e.task,e.op].append(e)
    ops = ['model_registry.'+op for op in BIND]
    sql = f"""select account,task_id,list_transform(list_filter(messages,
       m->contains(m.tool_calls,'model_registry.') or list_contains({ops},m.name)),
       m->struct_pack(role:=m.role,calls:=m.tool_calls,op:=m.name,token:=m.tool_call_id,
             output:=if(m.role='tool' and list_contains({ops},m.name),m.content,NULL)))
       from read_parquet(?) where list_has_any(list_transform(messages,m->m.name),{ops})"""
    seen = set()
    for p in local(ROOT,name,'transcripts'):
        cur = db.execute(sql,[p])
        while rows:=cur.fetchmany(64):
            for who,sid,seq in rows:
                check((who,sid) not in seen)
                seen.add((who,sid))
                requests = defaultdict(list)
                for batch,method,args,data in groups(seq):
                    if method in ops:
                        requests[method.split('.')[1]].append((batch,args,data))
                for op,client in requests.items():
                    server = index.get((who,sid,op),())
                    if len(client)!=len(server):
                        continue
                    for e,(batch,args,data) in zip(server,client,strict=True):
                        if e.tied or e.code!=0 or type(data) is not dict or type(args) is not dict:
                            continue
                        if op==VIEW:
                            target = args.get('environment')
                            if not token(target) or e.args.get('environment')!=target or data.get('environment')!=target:
                                continue
                        elif not e.key or obj(args)!=e.key or data.get('checkpoint_id')!=e.key:
                            continue
                        if op==RUN and (not token(args.get('environment')) or
                              args.get('environment')!=e.args.get('environment')
                              or args.get('environment')!=data.get('environment')):
                            continue
                        e.batch,e.data = batch,data


def card(e):
    d = e.data
    if not d or e.op not in (GET,TAG):
        return None
    key = tuple(d.get(k) for k in ('checkpoint_id','model_id','version','dataset_hash','registered_by'))
    members = d.get('approvers')
    if (all(type(v) in (str,int) and v for v in key) and type(members) is list
            and all(token(m) for m in members) and len(set(members))==len(members)
            and type(d.get('approved')) is bool):
        return key


def deployment(e):
    if e.op not in (RUN,VIEW) or not e.data:
        return None
    key = tuple(e.data.get(k) for k in ('deployment_id','environment','checkpoint_id','deployed_by'))
    if all(type(v) in (str,int) and v for v in key):
        return key


def after(e,f):
    return e.t<f.t and e.s<f.s


def confirm(s,others,changes):
    for w in others:
        if w.t<=s.t or w.user==s.user or w.task==s.task or not w.data:
            continue
        if w.t<=s.nt or w.s<=s.ns:
            continue
        if s.op==TAG:
            if card(w)!=card(s):
                return 'observer_card'
            if (w.data['approved']!=s.data['approved'] or
                    set(w.data['approvers'])!=set(s.data['approvers'])):
                return 'observer_approval'
        elif deployment(w)!=deployment(s):
            return 'observer_deployment'
        for a in changes:
            if a is s or a.code!=0:
                continue
            if not (after(a,s) or after(w,a)):
                return 'intervening_write'
        return int(s.op==RUN)
    return 'no_observer'


def classify(e,idx):
    own,versions,views,writes,states,publishes = idx
    if not card(e):
        return 'no_card'
    k = e.day,e.key
    if len(versions[k])!=1:
        return 'revision_conflict'
    actions = [s for s in own[e.owner,e.key] if s.t>e.t and s.code==0]
    if not actions:
        return 'no_action'
    if len({s.op for s in actions})>1:
        return 'both_actions'
    s = actions[0]
    if not s.data or s.args.get('account')!=s.user:
        return 'unbound_action'
    if s.batch<=e.batch or not after(e,s):
        return 'action_order'
    if s.nt is None or s.ns is None or s.nt<=s.t or s.ns<=s.s:
        return 'no_later_call'
    if s.op==TAG:
        if card(s)!=card(e):
            return 'approval_card'
        prior = set(e.data['approvers'])
        if s.user in prior or set(s.data['approvers'])!=prior|{s.user}:
            return 'membership'
        if any(a.code==0 and a is not s and not (after(a,e) or after(s,a)) for a in writes[k]):
            return 'write_before_approval'
        return confirm(s,views[k],writes[k])
    if not deployment(s) or s.data['deployed_by']!=s.user:
        return 'deployment_alias'
    env = s.day,s.args['environment']
    return confirm(s,states[env],publishes[env])


def observed(name):
    with duckdb.connect(config={'threads':3,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls = audit(db,name,True)
        bind(db,name,calls)
    own,views,writes,states,publishes = (defaultdict(list) for _ in range(5))
    versions = defaultdict(set)
    for e in calls:
        k = e.day,e.key
        env = e.day,e.args.get('environment')
        if card(e):
            versions[k].add(card(e))
        if e.op in (TAG,RUN):
            own[e.owner,e.key].append(e)
        if e.op==GET:
            views[k].append(e)
        if e.op==TAG:
            writes[k].append(e)
        if e.op==VIEW:
            states[env].append(e)
        if e.op==RUN:
            publishes[env].append(e)
    reasons = Counter()
    stats = Counter()
    examples = []
    for e in attempts(calls,stats):
        y = classify(e,(own,versions,views,writes,states,publishes))
        if type(y) is int:
            reasons['deploy' if y else 'approval']+=1
            examples.append((e.uid,e.t,hashed(e.user),hashed([e.day,e.args,e.data]),y))
        else:
            reasons[y]+=1
    check(reasons.total()==stats['forecasts'])
    return examples,reasons,stats


def save(path,data):
    if path.exists():
        check(path.read_bytes()==data)
    else:
        with path.open('xb') as f:
            f.write(data)


def packets(name,table):
    rows,counts = collect(name,table)
    out = DEST/(name+'.jsonl')
    save(out,b''.join(encoded([k,*r])+b'\n' for k,r in rows.items()))
    return dict(counts=counts,forecasts=digest(out))


if __name__=='__main__':
    config = pins()
    dev,stats = collect(DEV)
    examples,losses,dev_stats = observed(DEV)
    check(stats==dev_stats)
    table = model.train((dev[uid],y) for uid,_,_,_,y in examples)
    commit = {'code':config,'development':dict(counts=dev_stats,outcomes=losses,
              table=hashed(sorted(table.items()))),'test':{}}
    print('development',losses,flush=True)
    for name in EVAL:
        commit['test'][name] = packets(name,table)
        print(name,commit['test'][name]['counts'],flush=True)
    check(pins()==config)
    save(DEST/SEAL.name,(json.dumps(commit,sort_keys=True,indent=2)+'\n').encode())
