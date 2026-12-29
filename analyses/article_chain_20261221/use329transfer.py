"""Aggregate read-only sensitivity audit. No outcome required to admit a submission."""
from collections import Counter, defaultdict
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import use329 as ref
import duckdb
from capture320b import MANIFEST, digest, check, parse, hashed

MODELS = ('kimi_k26_single_day', 'deepseek_v4_flash_single_day', 'qwen36_27b_single_day',
          'gpt53_single_day', 'gpt53_multiday')
LABELS = ('attempts','keys','prior','ambiguous_version','conflict','consistent',
          'extra','unique_read','eligible','retained','repeat_job_key','later',
          'other','other_direct','other_extra','other_version','other_full')
CHANNELS = ('legacy','prefix','strict')


def source(root, model, channel):
    for entry in MANIFEST['files'][model][channel]:
        path = root / 'v303' / entry['path']
        check(path.stat().st_size == entry['bytes'] and digest(path) == entry['sha256'])
        yield str(path)


def transcripts(db, root, model):
    # Include sessions with calls but no tool response. Keep assistant boundaries.
    sql = f"""with t as (select account w, task_id sid,
         list_transform(list_filter(messages,m->m.role='assistant' or
          list_contains({list(ref.OPS)},m.name)),m->struct_pack(role:=m.role,
          calls:=if(m.role='assistant' and
            (contains(m.tool_calls,'model_registry.') or contains(m.tool_calls,'eval_server.')),
            m.tool_calls,NULL),op:=m.name,token:=m.tool_call_id,
          output:=if(m.role='tool',m.content,NULL))) seq from read_parquet(?))
        select w,sid,seq from t where list_count(list_filter(seq,
        m->m.calls is not null or list_contains({list(ref.OPS)},m.op)))>0"""
    seen = set()
    for path in source(root,model,'transcripts'):
        cur = db.execute(sql,[path])
        while rows := cur.fetchmany(32):
            for who,sid,seq in rows:
                check((who,sid) not in seen)
                seen.add((who,sid))
                yield who,sid,seq


def calls(seq):
    for i,m in enumerate(seq):
        if m['role'] != 'assistant' or not m['calls']:
            continue
        batch = parse(m['calls'])
        if type(batch) is not list:
            continue
        used = Counter(c.get('id') for c in batch)
        replies = defaultdict(list)
        j = i + 1
        while j < len(seq) and seq[j]['role'] == 'tool':
            replies[seq[j]['token']].append(seq[j])
            j += 1
        for c in batch:
            op = c['function']['name']
            if op not in ref.OPS:
                continue
            client = c['function'].get('arguments')
            if type(client) is str:
                client = parse(client)
            token = c.get('id')
            result = replies.get(token,())
            linked = bool(token and used[token] == len(result) == 1 and result[0]['op']==op)
            yield i,op,client,linked,result[0]['output'] if linked else None


def prefix(candidates,cfg):
    if not candidates:
        return 'no_read',False
    if len({v for _,v,_ in candidates}) != 1:
        return 'ambiguous_version',False
    prior = candidates[0][1]
    if any(cfg[f]!=prior[j] for j,f in enumerate(ref.FIELDS) if f in cfg):
        return 'conflict',False
    extra = any(f in cfg and all(f not in original for _,_,original in candidates)
                for f in ref.FIELDS)
    return 'consistent',extra


def collect(db, root, model):
    audit = ref.events(db,root,lambda r,ch:source(r,model,ch))
    result = {k:Counter({name:0 for name in LABELS}) for k in CHANNELS}
    witnesses, submissions, allkeys = defaultdict(list), [], Counter()
    facts = Counter()
    facts['audit_send'] = sum(len(v) for k,v in audit.items() if k[-1] == ref.SEND)
    for who,sid,seq in transcripts(db,root,model):
        order = Counter()
        reads = defaultdict(list)
        # Count identifier collisions in every decodable response, irrespective of cohort.
        for m in seq:
            if m['role']=='tool' and m['op']==ref.SEND:
                d = ref.obj(m['output'])
                if d.get('job_id'):
                    allkeys[hashed(d['job_id'])] += 1
                else:
                    facts['unresolved_job_id'] += 1
        for batch,op,client,linked,raw in calls(seq):
            i = order[op]
            order[op] += 1
            if op==ref.SEND:
                facts['calls_send'] += 1
            log = audit[who,sid,op]
            if i>=len(log) or type(client) is not dict:
                continue
            t,u,code,args,nt,ns,multi = log[i]
            day = u // 86_400_000_000
            if op==ref.SEND:
                # The prefix and its inclusion use no later tool response or exit code.
                cfg = ref.submitted(args)
                key = cfg.get('checkpoint_id')
                if multi!=1:
                    facts['tied_send'] += 1
                    continue
                keyed = type(key) is str and bool(key) and cfg == ref.submitted(client)
                candidates = [(clock,v,old) for clock,stamp,b,v,old in reads[day,key]
                              if clock<t and stamp<u and b<batch] if keyed else []
                decision,extra = prefix(candidates,cfg)
                strict = len(candidates)==1
                channels = []
                for name,r in result.items():
                    if name=='legacy' and not linked:
                        continue
                    r['attempts'] += 1
                    r['keys'] += int(keyed)
                    r['prior'] += bool(candidates)
                    if not candidates:
                        continue
                    r[decision] += 1
                    if decision!='consistent':
                        continue
                    r['extra'] += extra
                    r['unique_read'] += strict
                    if name=='strict' and not strict:
                        continue
                    r['eligible'] += 1
                    channels.append(name)
                if not channels or not linked:
                    continue
                data = parse(raw)
                sig = ref.signature(data)
                if (code!=0 or not sig or data['principal']!=who or
                        ref.obj(ref.obj(data['eval_config']).get('config_path'))!=cfg):
                    continue
                for name in channels:
                    result[name]['retained'] += 1
                submissions.append((day,hashed(data['job_id']),sig,t,u,nt,ns,who,sid,
                                    extra,'version' in cfg,all(f in cfg for f in ref.FIELDS),channels))
                continue
            if code!=0 or multi!=1 or not linked:
                continue
            data = parse(raw)
            if op==ref.READ:
                if type(data) is not dict or not all(type(data.get(f)) in (str,int) and data[f] for f in ref.FIELDS):
                    continue
                key = data['checkpoint_id']
                if client.get('checkpoint_id') != key or args.get('checkpoint_id') != key:
                    continue
                original = {f for f in ref.FIELDS if f in client or f in args}
                reads[day,key].append((t,u,batch,tuple(data[f] for f in ref.FIELDS),original))
            elif op==ref.OBS[0]:
                sig = ref.signature(data)
                if sig and data['job_id']==args.get('job_id')==client.get('job_id'):
                    witnesses[day,sig].append((who,sid,t,u,op))
            elif type(data) is list and all(args.get(f)==val for f,val in client.items()):
                for item in data:
                    sig = ref.signature(item)
                    if sig:
                        witnesses[day,sig].append((who,sid,t,u,op))
    eligible = Counter((row[0],row[1]) for row in submissions)
    for day,key,sig,t,u,nt,ns,who,sid,extra,version,full,channels in submissions:
        for name in channels:
            r = result[name]
            if (allkeys[key] if name=='strict' else eligible[day,key]) != 1:
                r['repeat_job_key'] += 1
                continue
            if not (nt and ns and t<nt and u<ns):
                continue
            later = [(w,s,op) for w,s,rt,ts,op in witnesses[day,sig] if nt<rt and ns<ts]
            r['later'] += bool(later)
            other = [(w,s,op) for w,s,op in later if who!=w and sid!=s]
            if other:
                r['other'] += 1
                r['other_direct'] += any(op==ref.OBS[0] for _,_,op in other)
                r['other_extra'] += extra
                r['other_version'] += version
                r['other_full'] += full
    print(model,dict(facts),flush=True)
    for name,r in result.items():
        check(r['prior']==r['ambiguous_version']+r['conflict']+r['consistent'])
        print(name, *(r[x] for x in LABELS),flush=True)


def main(root):
    print(*LABELS,flush=True)
    for model in MODELS:
        with duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
            db.execute('SET enable_progress_bar=false')
            collect(db,root,model)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
