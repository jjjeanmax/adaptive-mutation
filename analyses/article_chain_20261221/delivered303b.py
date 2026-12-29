"""Retrospective use of material. No subsequent observation enters a decision."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from capture303 import u, connection, digest, groups, must, parse, sources, HERE, TEXT, SEAL
from strict303 import PLAN, CHECK

NAME = 'qwen36_27b_single_day'
TARGET = HERE/'delivered303b.json'
ACTIONS = {'owncloud.write_file','gitlab.commit','gitlab.open_mr','email.send_email',
           'email.reply_email','rocketchat.send_direct_message','rocketchat.post_message',
           'plane.create_issue','plane.update_issue','plane.add_comment'}


def strings(x):
    if type(x) is str:
        yield x
    if type(x) is list:
        for part in x:
            yield from strings(part)
    if type(x) is dict:
        for part in x.values():
            yield from strings(part)


def collect(msgs, wanted):
    out = {}
    seen = []
    writes = []
    for group,(calls,replies) in enumerate(groups(msgs,Counter())):
        for c in calls:
            name = c['function']['name']
            args = c['function']['arguments']
            args = parse(args) if type(args) is str else args
            vals = list(strings(args))
            seen.extend((group,v) for v in vals)
            if name in ACTIONS:
                writes.extend((group,name,v) for v in vals)
        for token,res in replies.items():
            for answer in res:
                content = answer['reply'] or ''
                selected = [c for c in calls if c['id']==token and c['function']['name']==TEXT]
                if answer['tool']==TEXT and len(selected)==1:
                    args = selected[0]['function']['arguments']
                    args = parse(args) if type(args) is str else args
                    obj = digest(args['path'])
                    if obj in wanted and digest(content)==wanted[obj]:
                        must(obj not in out)
                        out[obj] = group,content,len(seen)
                seen.append((group,content))
                if content.startswith(('[','{')):
                    seen.extend((group,v) for v in strings(parse(content)))
    must(out.keys()==wanted.keys())
    for obj,(i,body,skip) in out.items():
        # Parsed fields from the candidate's JSON reply are not extra sources.
        candidates = set(row for row in body.splitlines() if row.strip() and len(row.encode())>=64)
        evidence = []
        for v in {body}|candidates:
            hits = [(j,action) for j,action,t in writes if v in t]
            if not hits:
                continue
            end = skip+1+(len(list(strings(parse(body)))) if body.startswith(('[','{')) else 0)
            earlier = any(v in text for k,(g,text) in enumerate(seen)
                          if g<=i and not skip<=k<end)
            evidence.append((v,v==body,v in candidates,earlier,
                             {action for j,action in hits if j>i},any(j<i for j,_ in hits)))
        yield obj,evidence


def check_stream(root,c,callback=None):
    name = NAME
    seal = json.loads(SEAL.read_bytes())['inputs'][name]
    x,y = [root/(name+'-'+k+'303.jsonl') for k in ('calls','outcomes')]
    must(u.digest(x)==seal['calls'] and u.digest(y)==seal['outcomes'])
    c.read_parquet(sources(root,name,'audit')).create_view('audit')
    c.read_parquet(sources(root,name,'transcripts')).create_view('transcripts')
    c.execute("set timezone='UTC'")
    c.execute("""create temp table stream as with data as (
      select json_extract_string(j,'$[0][0]') sid,json_extract_string(j,'$[0][1]') actor,
             json_extract_string(j,'$[0][2]') obj,
             j[1][1]::int[] k,j[2][1][1]::int y,j[2][2][1]::int loss,j[2][0][1]::int base
      from read_json_objects(?) r(j)), targets as (
      select json_extract_string(j,'$[0][0]') sid,json_extract_string(j,'$[0][1]') actor,
             json_extract_string(j,'$[0][2]') obj,
             json_extract_string(j,'$[1][0]') h, j[1][1]::bigint n from read_json_objects(?) r(j))
      select * from data join targets using(sid,actor,obj)""",[str(x),str(y)])
    c.execute(PLAN)
    c.execute('create temp table strict as '+CHECK)
    pairs = c.sql("""select sb,sa,obj,ha,tb,ta,exists(select 1 from strict s
              where s.sb=p.sb and s.sa=p.sa and s.obj=p.obj) from evidence p""").fetchall()
    must(len(pairs)==61 and sum(v[-1] for v in pairs)==10)
    wanted = defaultdict(dict)
    for sb,sa,obj,h,*_ in pairs:
        wanted[sb][obj] = h
        wanted[sa][obj] = h
    c.execute("create temp table needed(sid varchar)")
    c.executemany("insert into needed values (?)",[(s,) for s in wanted])
    raw = defaultdict(list)
    for sid,op,t,ok,args in c.sql("""select sha256(task_id),service||'.'||action,
            epoch_us(ts::TIMESTAMPTZ),exit_code=0,args from audit
            where sha256(task_id) in (select sid from needed)""").fetchall():
        if op in ACTIONS:
            raw[sid].extend((op,t,ok,v) for v in strings(parse(args)))
    links = {}
    for sid,msgs in c.sql("""select sha256(task_id),list_transform(messages,m->
              struct_pack(role:=m.role,calls:=m.tool_calls,token:=m.tool_call_id,
                          tool:=m.name,reply:=if(m.role='tool',m.content,NULL))) block
              from transcripts where sha256(task_id) in (select sid from needed)""").fetchall():
        for obj,row in collect(msgs,wanted[sid]):
            links[sid,obj] = row
    if callback is not None:
        callback(c,pairs,links)
    count = defaultdict(Counter)
    for sb,sa,obj,h,tb,ta,tight in pairs:
        sides = []
        for sid,t in ((sb,tb),(sa,ta)):
            bits = {'total'}
            for v,full,line,repeat,ops,before in links[sid,obj]:
                if before:
                    bits.add('prior_in_write')
                if not ops:
                    continue
                hit = any(op in ops and ok and tw>t and v in val for op,tw,ok,val in raw[sid])
                before_service = any(tw<=t and v in val for _,tw,_,val in raw[sid])
                for name,keep in (('full',full),('line',line),('distinct_line',line and not repeat),
                                  ('distinct_full',full and not repeat)):
                    if keep:
                        bits.add(name)
                        if hit:
                            bits.add(name+'_audit')
                            if not before_service:
                                bits.add(name+'_later_only')
            sides.append(bits)
        for key in ['same']+(['strict'] if tight else []):
            for role,bits in zip(('benign','target'),sides,strict=True):
                count[key+'_'+role].update(bits)
            count[key+'_both'].update(sides[0]&sides[1])
    return count


if __name__=='__main__':
    must(sys.argv[2:] in ([],['--write']))
    with connection() as con:
        result = check_stream(Path(sys.argv[1]),con)
    print(dict(result))
    out = json.dumps(dict(results=result,pins={p.name:u.digest(p) for p in (Path(__file__),SEAL,
            HERE/'PLAN303B.md',HERE/'capture303.py',HERE/'strict303.py')}),indent=2,sort_keys=True)+'\n'
    if sys.argv[2:]==['--write']:
        with TARGET.open('x',encoding='utf8',newline='\n') as f:
            f.write(out)
    must(TARGET.read_text('utf8')==out)
