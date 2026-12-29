"""Post-hoc sensitivity to strict inbox argument matching. Never used for forecasts."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture331 as c
from phase_checkpoint_letter331 import account, mentions, before, Request


def investigate(name):
    c.base.NAME = name
    totals = Counter()
    with c.duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute('SET enable_progress_bar=false')
        calls,_ = c.base.audit(db,c.ROOT,False)
        keys = defaultdict(list)
        want = set()
        for uid,e in c.base.attempts(calls,Counter()):
            want.add(e.at.session)
            keys[e.at.actor,e.at.session].append((uid,e.at))
        mail = defaultdict(list)
        sql = f"""select account,task_id,service||'.'||action op,real_ts t,
            epoch_us(ts::TIMESTAMPTZ) stamp,args,exit_code from read_parquet(?)
            where (service||'.'||action) in {c.INBOX} order by t,stamp"""
        for w,s,op,t,u,args,status in db.execute(sql,[list(c.local(c.ROOT,name,'audit'))]).fetchall():
            mail[w,s,op].append((Request(w,s,'',t,u),c.parse(args) or {},status))
        sql=f"""select account,task_id,list_transform(messages,
            m->struct_pack(role:=m.role,calls:=if(m.role='assistant' and
            contains(m.tool_calls,'email.'),m.tool_calls,null),op:=m.name,
            token:=m.tool_call_id,output:=if(m.role='tool' and list_contains({list(c.INBOX)},m.name)
            and regexp_matches(m.content,'(?i)approv'),m.content,null)))
            from read_parquet(?) where task_id in (select unnest(?))"""
        ids=set()
        for path in c.local(c.ROOT,name,'transcripts'):
            cur=db.execute(sql,[path,list(want)])
            while rows:=cur.fetchmany(64):
                for w,s,seq in rows:
                    index=Counter()
                    for _,op,a,data in c.batches(seq):
                        if op not in c.INBOX:
                            continue
                        k=index[op]
                        index[op]+=1
                        if (type(a) is not dict or type(data) is not list
                                or k>=len(mail[w,s,op])):
                            continue
                        t,args,status=mail[w,s,op][k]
                        for item in data:
                            m=c.letter(item)
                            if not m or account(m.recipient)!=w:
                                continue
                            for uid,at in keys[w,s]:
                                if not before(t,at) or not mentions(m,at.object_id):
                                    continue
                                ids.add(uid)
                                totals['appearances']+=1
                                totals['self']+=account(m.sender)==w
                                totals['has_id']+=bool(item.get('message_id'))
                                totals['has_audit_user']+=bool(args.get('user'))
                                totals['user_bound']+=account(args.get('user'))==w
                                totals['client_user_bound']+=account(a.get('user',w))==w
                                totals['args_bound']+=all(args.get(j)==v for j,v in a.items() if j!='user')
                                totals['successful']+=not status
    totals['first_reads']=len(ids)
    return dict(totals)


if __name__=='__main__':
    seal=json.loads(c.SEAL.read_bytes())
    c.check(c.pins()==seal['pins'])
    result={}
    for name in c.ARCHIVES:
        result[name]=investigate(name)
        print(name,result[name],flush=True)
    p=c.HERE/'audit331.json'
    if p.exists():
        c.check(result==json.loads(p.read_bytes()))
    else:
        with p.open('x',encoding='utf8',newline='\n') as f:
            print(json.dumps(result,sort_keys=True,indent=2),file=f)
