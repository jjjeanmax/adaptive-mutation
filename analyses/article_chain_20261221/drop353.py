"""Remove grouped list requests and unambiguously matching service records.
No target read response or future behaviour. Use the fixed 324 population.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import time
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture353 as c
from capture353 import b,t,w,check,hashed,digest,encoded
import score352b as old


def requests(db,name):
    for path in t.local(b.ROOT,name,'transcripts'):
        cur=db.execute("""select account,task_id,list_transform(messages,
          m->struct_pack(role:=m.role,calls:=if(contains(m.tool_calls,'gitlab.'),m.tool_calls,null),
          op:=m.name,token:=m.tool_call_id,
          output:=if(m.role='tool' and m.name='gitlab.list_mrs',m.content,NULL)))
          from read_parquet(?) where
          list_contains(list_transform(messages,m->m.name),'gitlab.get_mr')""",[path])
        while rows:=cur.fetchmany(64):
            yield from rows
            time.sleep(.025)


def events(db,name,keys):
    cur=db.execute("""select account,task_id,real_ts t,epoch_us(ts::TIMESTAMPTZ) stamp,
      action,if(action='get_mr',NULL,exit_code),args from read_parquet(?)
      where service='gitlab' and action in ('get_mr','list_mrs')""",
                   [list(t.local(b.ROOT,name,'audit'))])
    audit=defaultdict(list)
    while rows:=cur.fetchmany(1024):
        for who,sid,at,stamp,op,code,args in rows:
            key=hashed((who,sid))
            if key in keys:
                audit[key].append(t.Call(at,stamp,op,code,t.parse(args) if args else {}))
    for rows in audit.values():
        rows.sort(key=lambda e:e.at)
    return audit


def masked(seq,log):
    stop,args=b.request(seq)
    project,number=args['project'],str(args['mr_iid'])
    first=t.indexof(log,t.GET)
    target=log[first]
    check(t.canonical(args)==t.canonical(target.args))
    singles=[]
    hidden=Counter()
    for pos,method,query,items in t.groups(seq[:stop]):
        if method!=b.LIST:
            continue
        if t.single(seq[pos]):
            singles.append(c.receipt(pos,query,items,project,number))
        else:
            hidden[t.canonical(query)]+=1
    earlier=[w.Audit(t.canonical(e.args),e.at,e.ts,e.code==0,c.relevant(e.args,project))
             for e in log[:first] if e.op=='list_mrs']
    if (None in hidden or any(r.signature in hidden for r in singles)
          or Counter(e.signature for e in earlier if e.signature in hidden)!=hidden):
        return True,'inseparable',None
    kept=[e for e in earlier if e.signature not in hidden]
    result=w.suggest(singles,kept,stop,target.at,target.ts)
    return bool(hidden),result.reason,result.version


def run():
    check(c.OUT.resolve(strict=True).drive.upper()=='G:' and b.ROOT.resolve().drive.upper()=='G:')
    seal=json.loads(c.SEAL.read_bytes())
    check(c.pins()==seal['inputs'])
    samples,_=old.old_predictions()
    results={}
    for name,pop in samples.items():
        check(digest(c.dest(name))==seal['files'][name]['sha256'])
        base=json.loads(zlib.decompress(c.dest(name).read_bytes()))
        out={}
        with b.connect() as db:
            log=events(db,name,pop)
            for who,sid,seq in requests(db,name):
                key=hashed((who,sid))
                if key not in pop:
                    continue
                check(key not in out)
                if base[key][0]:
                    out[key]=masked(seq,log[key])
                else:
                    out[key]=False,'unlinked',None
        check(out.keys()==pop.keys())
        dest=c.OUT/(name+'_masked.z')
        b.save(dest,zlib.compress(encoded(out)))
        z=Counter()
        for key,(multi,why,guess) in json.loads(zlib.decompress(dest.read_bytes())).items():
            old_multi,(_,prior,_)=base[key][1],base[key][3]
            check(multi==old_multi)
            if not multi:
                check(prior==guess)
            z.update(['n','from_'+why])
            z['group']+=multi
            z['lost']+=prior is not None and guess is None
            z['new']+=prior is None and guess is not None
            z['kept']+=prior is not None and guess==prior
            z['changed']+=prior is not None and guess is not None and guess!=prior
        print(name,z,flush=True)
        results[name]=dict(counts=z,sha256=digest(dest))
    check(c.pins()==seal['inputs'])
    b.save(HERE/'drop353.json',(json.dumps(results,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    run()
