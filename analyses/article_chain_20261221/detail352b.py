"""Post hoc reason for rejection of lists. No replay or change to the forecast."""
from collections import Counter
import json
from pathlib import Path
import sys
import time
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture352b as b
from capture352b import t


def classify(raw):
    if not raw:
        return 'missing'
    if raw.lstrip().startswith('[') and not raw.rstrip().endswith(']'):
        return 'cut_array'
    if 'truncat' in raw.lower():
        return 'truncation_word'
    if type(t.parse(raw)) is list:
        return 'array'
    if t.parse(raw) is not None:
        return 'other_json'
    return 'unknown_format'


def diagnose(db,name):
    p=t.local_path(b.ROOT,name)
    t.check(t.digest(p)==json.loads(t.SEAL.read_bytes())['forecasts'][name]['sha256'])
    wanted={json.loads(x)[0] for x in p.read_bytes().splitlines()}
    early=json.loads(zlib.decompress(b.dest(name).read_bytes()))
    counts,classes,unbound=Counter(),Counter(),Counter()
    for path in t.local(b.ROOT,name,'transcripts'):
        query="""select account,task_id,list_transform(messages,
          m->struct_pack(role:=m.role,calls:=if(contains(m.tool_calls,'gitlab.'),m.tool_calls,null),
          op:=m.name,token:=m.tool_call_id,
          output:=if(m.role='tool' and m.name='gitlab.list_mrs',m.content,NULL)))
          from read_parquet(?) where list_contains(list_transform(messages,m->m.name),'gitlab.get_mr')"""
        cur=db.execute(query,[path])
        while rows:=cur.fetchmany(64):
            for who,sid,seq in rows:
                k=t.hashed((who,sid))
                if k not in wanted:
                    continue
                wanted.remove(k)
                stop,_=b.request(seq)
                detail=Counter()
                for j,op,arg,data in t.groups(seq[:stop]):
                    if op!=b.LIST:
                        continue
                    if type(arg) is not dict:
                        detail['unlinked']+=1
                        unbound['unresolved']+=1
                    elif not t.single(seq[j]):
                        detail['unlinked']+=1
                        unbound['batch']+=1
                    elif type(data) is list:
                        detail['full']+=1
                    else:
                        reason=classify(seq[j+1]['output'])
                        classes[reason]+=1
                        detail['cut' if reason=='cut_array' else 'nonlist']+=1
                t.check(detail==early[k][-1])
                if early[k][0]=='unlinked':
                    counts['with_unlinked_call' if detail['unlinked'] else 'other_alignment']+=1
            time.sleep(.025)
    t.check(not wanted)
    return dict(other=classes,unlinked=unbound,sessions=counts)


if __name__=='__main__':
    seal=json.loads(b.SEAL.read_bytes())
    t.check(b.pins()==seal['inputs'])
    results={}
    with b.connect() as db:
        for name in t.NAMES[1:]:
            t.check(t.digest(b.dest(name))==seal['files'][name]['sha256'])
            results[name]=diagnose(db,name)
            print(name,results[name],flush=True)
    b.save(HERE/'detail352b.json',(json.dumps(results,sort_keys=True,indent=2)+'\n').encode())
