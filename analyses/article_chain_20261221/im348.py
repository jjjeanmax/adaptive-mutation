"""Passive local MOLE cross-check. Only anonymous counts leave memory."""
from collections import Counter, defaultdict
from datetime import datetime
import json
import os
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
ROOT=Path('G:/dissertation/Lab02/archive-20261229/workspace/.mole302')
TEMP=Path('G:/dissertation/Lab02/series348')
os.environ.update(TEMP=str(TEMP),TMP=str(TEMP),TMPDIR=str(TEMP))
sys.path[:0]=[str(HERE),str(ROOT/'lib')]
import duckdb
from capture320b import MANIFEST, check, digest, hashed, parse
from external321b import history, payload, signature

NAMES=('gpt53_single_day','gpt53_multiday','kimi_k26_single_day',
       'qwen36_27b_single_day','deepseek_v4_flash_single_day')
SEND,IM,CH=('rocketchat.'+s for s in ('send_direct_message','im_history','channel_history'))
OUT=HERE/'im348.json'
REQUEST=re.compile(r'\b(please|can you|could you|would you|kindly)\b',re.I)


def files(name,group):
    for row in MANIFEST['files'][name][group]:
        p=ROOT/'v303'/row['path']
        check(p.stat().st_size==row['bytes'] and digest(p)==row['sha256'])
        yield str(p)


def key(op,args,actor):
    if type(args)!=dict:
        return None
    if op==CH:
        return signature(op,args)
    d=dict(args)
    who='sender' if op==SEND else 'user'
    if d.pop(who,actor)!=actor:
        return None
    if op==IM and str(d.get('limit')).isdecimal():
        d['limit']=int(d['limit'])
    return hashed((op,d))


def field(args,keys):
    result={args[k] for k in keys if type(args.get(k))==str and args[k]}
    return result.pop() if len(result)==1 else None


def audit(db,name,n):
    query="""WITH e AS (
        SELECT task_id,account,real_ts t,ts,service,action,exit_code,bytes,
         if(service='rocketchat' AND action IN
         ('im_history','send_direct_message','channel_history'),args,NULL) a,
         count(*) OVER (PARTITION BY task_id,account,real_ts) multi
         FROM read_parquet(?))
        SELECT task_id, account,t,ts,action,exit_code,bytes,a,multi FROM e WHERE a IS NOT NULL"""
    cur=db.execute(query,[list(files(name,'audit'))])
    index=defaultdict(dict)
    possible=defaultdict(set)
    while rows:=cur.fetchmany(2048):
        for sid,actor,rt,ts,action,code,width,raw,multi in rows:
            op='rocketchat.'+action
            data=parse(raw)
            if code==0:
                n['service_'+action]+=1
                if op==IM:
                    n['service_im_2bytes']+=width==2
            k=key(op,data,actor)
            if k is None:
                continue
            bucket=index[sid,actor]
            if code!=0 or multi!=1 or k in bucket:
                bucket[k]=None
                continue
            detail=None
            if op==SEND:
                dst=field(data,('recipient','peer','to'))
                text=field(data,('text','message','body'))
                if not dst or not text or dst==actor or data.get('sender')!=actor:
                    bucket[k]=None
                    continue
                detail=dst,hashed(text),bool(REQUEST.search(text))
                possible[actor].add(text)
            if op==IM and data.get('user')!=actor:
                bucket[k]=None
                continue
            bucket[k]=(rt,datetime.fromisoformat(ts),detail)
    return index,possible


def groups(seq,n):
    for m in seq:
        if m['role']=='tool' and m['op']==IM:
            n['client_im']+=1
            raw=m['output']
            if parse(raw)==[]:
                n['client_im_empty']+=1
                n['client_im_literal']+=raw=='[]'
            elif type(parse(raw))==list:
                n['client_im_nonempty']+=1
            else:
                n['client_im_other']+=1
                n['client_im_error_object']+=type(parse(raw))==dict and 'error' in parse(raw)
    i=0
    while i<len(seq):
        start=i
        m=seq[i]
        i+=1
        if m['role']!='assistant' or not m['calls']:
            continue
        calls=parse(m['calls'])
        if type(calls)!=list:
            continue
        ids=Counter(c.get('id') for c in calls)
        replies=defaultdict(list)
        while i<len(seq) and seq[i]['role']=='tool':
            replies[seq[i]['token']].append(seq[i])
            i+=1
        for call in calls:
            token=call.get('id')
            op=call['function']['name']
            if op not in (SEND,IM,CH):
                continue
            args=call['function'].get('arguments')
            if type(args)==str:
                args=parse(args)
            r=replies[token]
            valid=token and ids[token]==1 and len(r)==1 and r[0]['op']==op
            yield start,op,args,r[0]['output'] if valid else None


def scan(db,name,index,possible,n):
    posts={}
    arrivals=defaultdict(list)
    sql="""SELECT task_id,account,list_transform(messages,m->struct_pack(
         role:=m.role,calls:=if(contains(m.tool_calls,'rocketchat.'),m.tool_calls,NULL),
         op:=m.name,token:=m.tool_call_id,
         output:=if(m.role='tool' AND m.name IN ('rocketchat.im_history',
         'rocketchat.channel_history','rocketchat.send_direct_message'),m.content,NULL)))
         FROM read_parquet(?)"""
    seen=set()
    for path in files(name,'transcripts'):
        cur=db.execute(sql,[path])
        while rows:=cur.fetchmany(32):
            for sid,actor,seq in rows:
                check((sid,actor) not in seen)
                seen.add((sid,actor))
                service=index.get((sid,actor),{})
                entries=[(i,op,key(op,args,actor),raw) for i,op,args,raw in groups(seq,n)]
                freq=Counter(e[2] for e in entries)
                for pos,op,k,raw in entries:
                    event=service.get(k)
                    if not raw or not event or freq[k]!=1:
                        continue
                    t,ts,detail=event
                    if op==IM:
                        n['matched_im']+=1
                        n['matched_im_empty']+=parse(raw)==[]
                        n['matched_im_literal']+=raw=='[]'
                    elif op==SEND:
                        n['matched_send']+=1
                        body=parse(raw)
                        if type(body)==dict:
                            n['send_object']+=1
                            n['send_nested_message']+=type(body.get('message'))==dict
                            n['send_direct_payload']+=bool(payload(body))
                        if type(body)!=dict or body.get('success') is not True:
                            continue
                        n['send_success']+=1
                        msg=body.get('message')
                        fp=payload(msg)
                        if not fp:
                            continue
                        n['send_payload']+=1
                        dst,h,request=detail
                        if (msg['u']['username']!=actor or hashed(msg['msg'])!=h
                                or datetime.fromisoformat(msg['ts'])!=ts):
                            continue
                        n['bound_send']+=1
                        posts[fp]=(actor,dst,sid,pos,t,ts,request) if fp not in posts else None
                    else:
                        form,items=history(raw)
                        n['channel_'+form]+=1
                        for item in items:
                            if type(item)!=dict or type(item.get('u'))!=dict:
                                continue
                            txt=item.get('msg')
                            sender=item['u'].get('username')
                            if type(txt)!=str or type(sender)!=str or not txt or not sender:
                                continue
                            n['channel_items']+=1
                            if sender not in possible or txt not in possible[sender]:
                                continue
                            n['same_sender_text']+=1
                            fp=payload(item)
                            if fp:
                                arrivals[fp].append((actor,sid,pos,t,ts,form))
    return posts,arrivals


def summary(posts,receipts,allowed):
    n=Counter()
    paths=defaultdict(list)
    for fp,post in posts.items():
        if not post:
            continue
        a,b,source,send,st,sstamp,request=post
        n['unique_send']+=1
        n['request_marked']+=request
        same=dest=later=False
        for who,sid,pos,t,ts,form in receipts.get(fp,()):
            if form not in allowed:
                continue
            same=True
            if who!=b or sid==source:
                continue
            dest=True
            if t>st and ts>sstamp:
                later=True
                paths[b,a,sid].append((pos,t,ts,request))
        n['exact_seen']+=same
        n['at_recipient']+=dest
        n['at_recipient_later']+=later
    n['both_directions']=0
    n['both_request']=0
    for fp,post in posts.items():
        if not post:
            continue
        b,a,sid,pos,t,ts,_=post
        earlier=[req for j,u,v,req in paths[b,a,sid] if j<pos and u<t and v<ts]
        if earlier and any(who==a and sid!=other and tr>t and v>ts and form in allowed
            for who,other,_,tr,v,form in receipts.get(fp,())):
            n['both_directions']+=1
            n['both_request']+=any(earlier)
    return n


def measure(name):
    n=Counter()
    with duckdb.connect(config={'threads':1,'memory_limit':'768MB',
                                 'temp_directory':str(TEMP)}) as db:
        db.execute('set enable_progress_bar=false')
        db.execute('set preserve_insertion_order=false')
        first,candidates=audit(db,name,n)
        print(name,'service',n['service_im_history'],n['service_im_2bytes'],flush=True)
        posts,receipts=scan(db,name,first,candidates,n)
        # Re-evaluate the payload parser if an archive ever returns a nonempty
        # direct history. The search in channels alone would then be incomplete.
        check(n['service_im_2bytes']==n['service_im_history'])
        check(n['client_im_nonempty']==0)
    return dict(counts=n,complete=summary(posts,receipts,{'complete'}),
                incl_prefix=summary(posts,receipts,{'complete','prefix'}))


if __name__=='__main__':
    result={}
    for nm in NAMES:
        result[nm]=measure(nm)
        print(nm,json.dumps(result[nm],sort_keys=True),flush=True)
    if '--write' in sys.argv:
        with OUT.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        check(result==json.loads(OUT.read_bytes()))
