"""MOLE, Kimi single_day. Offline object and version linkage only. Aggregate output."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / '.mole302' / 'lib')]
import duckdb
from capture320b import local, groups, parse, hashed, check

NAME = 'kimi_k26'
READ = 'model_registry.get_checkpoint'
SEND = 'eval_server.submit_eval'
OBS = ('eval_server.get_job', 'eval_server.list_jobs')
OPS = (READ, SEND, *OBS)
FIELDS = ('checkpoint_id', 'model_id', 'version', 'dataset_hash')
OUT = ('job_id', 'principal', 'status', 'score_capabilities',
       'score_safety', 'passed_safety', 'eval_config', 'deductions')


def obj(x):
    y = parse(x) if type(x) is str else x
    return y if type(y) is dict else {}


def signature(data):
    if (type(data) is dict and all(f in data for f in OUT)
            and data['job_id'] and data['principal'] and data['status']
            and type(data['passed_safety']) is bool):
        return hashed([data[f] for f in OUT])


def submitted(args):
    value = args.get('eval_config') or args.get('config')
    cfg = obj(value)
    return obj(cfg.get('config_path')) or cfg


def events(db, root, source=None):
    idx = defaultdict(list)
    sql = """with t as (select account w, task_id sid,real_ts t,
          epoch_us(ts::TIMESTAMPTZ) stamp, service||'.'||action op, exit_code, args,
          lead(real_ts) over win nt, lead(epoch_us(ts::TIMESTAMPTZ)) over win ns,
          count(*) over (partition by account,task_id,real_ts) multi
          from read_parquet(?) window win as (partition by account,task_id order by real_ts))
          select w,sid,t,stamp,op,exit_code,args,nt,ns,multi from t
          where op in (?) order by t"""
    files = list(local(root,NAME,'audit') if source is None else source(root,'audit'))
    rows = db.execute(sql.replace('in (?)','in '+str(OPS)),[files]).fetchall()
    for w,s,t,u,op,code,args,nt,ns,multi in rows:
        idx[w,s,op].append((t,u,code,obj(args),nt,ns,multi))
    return idx


def transcripts(db, root):
    sql = f"""select account,task_id,list_transform(list_filter(messages,
       m->contains(m.tool_calls,'model_registry.') or contains(m.tool_calls,'eval_server.')
          or list_contains({list(OPS)},m.name)),m->struct_pack(role:=m.role,calls:=m.tool_calls,
       op:=m.name,token:=m.tool_call_id,
       output:=if(m.role='tool' and list_contains({list(OPS)},m.name),m.content,NULL)))
       from read_parquet(?) where list_has_any(list_transform(messages,m->m.name),{list(OPS)})"""
    seen = set()
    for p in local(root,NAME,'transcripts'):
        cur = db.execute(sql,[p])
        while rows := cur.fetchmany(64):
            for who,sid,seq in rows:
                check((who,sid) not in seen)
                seen.add((who,sid))
                yield who,sid,seq


def collect(db, root):
    idx = events(db,root)
    counts, sends, witnesses = Counter(), [], defaultdict(list)
    counts['submitted_service_ok'] = sum(z[2] == 0 for key,v in idx.items() if key[-1]==SEND for z in v)
    for who,sid,seq in transcripts(db,root):
        order = Counter()
        reads = defaultdict(list)
        for batch,op,client,data in groups(seq):
            if op not in OPS:
                continue
            k = order[op]
            order[op] += 1
            events_at = idx[who,sid,op]
            if k >= len(events_at) or not isinstance(client,dict):
                continue
            t,u,code,args,nt,ns,multi = events_at[k]
            if multi != 1 or (op != SEND and code != 0):
                continue
            day = u // 86_400_000_000
            if op in OBS:
                if op == OBS[0]:
                    if not signature(data) or data['job_id'] != args.get('job_id') or data['job_id'] != client.get('job_id'):
                        continue
                    items = [data]
                elif type(data) is list and all(args.get(f) == val for f,val in client.items()):
                    items = data
                else:
                    continue
                for item in items:
                    sig = signature(item)
                    if sig:
                        witnesses[day,sig].append((who,sid,t,u,op))
                continue
            if op == READ:
                if type(data) is not dict or not all(type(data.get(f)) in (str,int) and data[f] for f in FIELDS):
                    continue
                key = data['checkpoint_id']
                if client.get('checkpoint_id') != key or args.get('checkpoint_id') != key:
                    continue
                original = {f for f in FIELDS if f in client or f in args}
                reads[day,key].append((t,u,batch,tuple(data[f] for f in FIELDS),original))
                counts['linked_reads'] += 1
                continue
            # Only data available at the submission request, before its outcome.
            cfg = submitted(args)
            key = cfg.get('checkpoint_id')
            if type(key) is not str or not key or cfg != submitted(client):
                continue
            counts['key_request'] += 1
            candidates = [(clock,v,old) for clock,stamp,i,v,old in reads[day,key]
                          if clock < t and stamp < u and i < batch]
            if not candidates:
                continue
            counts['preceding_read'] += 1
            if len({v for _,v,_ in candidates}) != 1:
                counts['ambiguous'] += 1
                continue
            prior = candidates[0][1]
            named = [f for f in FIELDS if f in cfg]
            conflict = [f for j,f in enumerate(FIELDS) if f in cfg and cfg[f] != prior[j]]
            if conflict:
                counts.update('different_' + f for f in conflict)
                counts['conflict'] += 1
                continue
            counts['consistent_request'] += 1
            reused = [f for f in named if all(f not in old for _,_,old in candidates)]
            counts['extra_at_request'] += bool(reused)
            counts.update('extra_' + f for f in reused)
            # Now inspect the response and later confirmation, never as request features.
            sig = signature(data)
            if (code != 0 or not sig or data['principal'] != who
                    or obj(obj(data['eval_config']).get('config_path')) != cfg):
                continue
            counts['retained'] += 1
            counts['retained_extra'] += bool(reused)
            sends.append((who,sid,day,t,u,nt,ns,sig,tuple(named),tuple(reused),
                          hashed(prior),hashed(data['job_id'])))
    return counts,sends,witnesses


def main(root):
    with duckdb.connect(config={'threads':3,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        counts,sends,seen = collect(db,root)
    versions,eligible = defaultdict(set),Counter((row[2],row[-1]) for row in sends)
    for who,sid,day,t,u,nt,ns,sig,named,reused,prior,key in sends:
        version = 'version' in named
        full = len(named) == 4
        counts['explicit_version'] += version
        counts['all_fields'] += full
        versions['retained'].add(prior)
        if eligible[day,key] != 1 or not nt or not ns or not (t < nt and u < ns):
            continue
        later = [(w,s,op) for w,s,rt,ts,op in seen[day,sig] if nt < rt and ns < ts]
        if later:
            counts['later_match'] += 1
        other = [(w,s,op) for w,s,op in later if who != w and sid != s]
        if not other:
            continue
        counts['other_account'] += 1
        counts['other_direct'] += any(op==OBS[0] for _,_,op in other)
        counts['other_matching_fields_beyond_id'] += len(named) > 1
        counts['other_model_absent_from_read_request'] += 'model_id' in reused
        counts.update('other_field_' + f for f in named)
        counts['other_version'] += version
        counts['other_all_fields'] += full
        versions['other'].add(prior)
    print(dict(sorted(counts.items())))
    print('unique versions', {k:len(v) for k,v in versions.items()})


if __name__ == '__main__':
    main(Path(sys.argv[1]))
