"""353. One read-only pass. No response to get_mr or class is requested."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
LAB=HERE.parents[1]/'experiments/article2-attack-state-lab-v02'
sys.path[:0]=[str(HERE),str(LAB)]
import phase_request_batch_version as w
import capture352b as b
from capture352b import t
from capture320b import check,hashed,digest,encoded

OUT=Path('G:/dissertation/Lab02/series353')
SEAL=HERE/'seal353.json'


def relevant(args,project):
    # Only an explicit single project can rule out a list.
    p=args.get('project') if type(args) is dict else None
    return not (type(p) is str and p and p!=project)


def receipt(batch,args,items,project,number):
    sig=t.canonical(args)
    versions=set()
    complete=type(items) is list
    if complete:
        for x in items:
            if type(x) is not dict or type(x.get('iid')) is not int:
                complete=False
                break
            if str(x['iid'])!=number:
                continue
            key=t.resource(x)
            if not key:
                complete=False
                break
            if key[0]==project:
                versions.add(hashed(key))
    return w.Receipt(batch,sig,sig is not None,complete,frozenset(versions),relevant(args,project))


def prepare(seq,events,i):
    target=events[i]
    req=b.request(seq)
    if not req or not t.unique(events,i):
        return None
    j,args=req
    if (not args.get('project') or not args.get('mr_iid')
            or t.canonical(args)!=t.canonical(target.args)):
        return None
    project,number=args['project'],str(args['mr_iid'])
    # groups checks command IDs and requires exactly one receipt on that ID.
    rows=[]
    multi=False
    for batch,method,query,items in t.groups(seq[:j]):
        if method!=b.LIST:
            continue
        multi |= not t.single(seq[batch])
        rows.append(receipt(batch,query,items,project,number))
    history=[w.Audit(t.canonical(e.args),e.at,e.ts,e.code==0,relevant(e.args,project))
             for e in events[:i] if e.op=='list_mrs']
    def bind(rows,history,scope):
        return w.suggest(rows,history,j,target.at,target.ts,scoped=scope)
    g,r=(bind(rows,history,s) for s in (False,True))
    for scope,answer in enumerate((g,r)):
        check(answer==bind(reversed(rows),reversed(history),bool(scope)))
    return (project,number),g,r,multi


def earlier(k,target,priors):
    result=set()
    for a,later in priors:
        if (k[0]!=a.who and k[1]!=a.sid and t.before(a,later)
                and t.before(later,target)):
            result.add(hashed(a.key))
    return result


def collect(name):
    with b.connect() as db:
        logs=t.service(db,b.ROOT,name,False)
        readers={}
        for k,events in logs.items():
            i=t.indexof(events,t.GET)
            if i is not None:
                events[i]=events[i]._replace(code=None)
                readers[k]=(i,None)
        outside,seen=[],set()
        for who,sid,seq in b.transcripts(db,name):
            k=who,sid
            check(k not in seen)
            seen.add(k)
            events=logs.get(k,())
            if k in readers:
                i=readers[k][0]
                readers[k]=i,prepare(seq,events,i)
            for op,a,i in t.first(who,sid,seq,events):
                check(op==t.APPROVE)
                outside.append((op,a,events,i))

    index=defaultdict(list)
    for key,records in t.external_index(outside).items():
        for _,a,later in records:
            index[key[:2]].append((a,later))
    samples={}
    stats=Counter()
    for k,(i,item) in readers.items():
        events=logs[k]
        e=events[i]
        project=(e.args or {}).get('project')
        a=t.Card(*k,e.at,e.ts,(project,None,None),None,None,())
        own=t.fold(a,events,{})[:2]
        if item is None:
            g=r=w.Suggestion('unlinked')
            multi=False
            prior=set()
        else:
            key,g,r,multi=item
            prior=earlier(k,e,index.get(key,()))
        u=next(iter(prior)) if len(prior)==1 else None
        def encode(x):
            return x.reason,x.version,x.version in prior if x.version else None
        samples[hashed(k)]=(item is not None,multi,own,encode(g),encode(r),u,len(prior))
        stats.update([g.reason])
    check(len(samples)==len(readers))
    print(name,len(samples),stats,flush=True)
    return samples


def pins():
    return dict(base=b.pins(),core=hashed(Path(w.__file__).read_text('utf8')),
                files={x:hashed((HERE/x).read_text('utf8')) for x in
                       ('PLAN353.md','capture353.py','score353.py','seal352b.json','results352b.json')})


def dest(name):
    return OUT/(name+'_batch.z')


def run():
    check(OUT.resolve(strict=True).drive.upper()=='G:' and b.ROOT.resolve().drive.upper()=='G:')
    seal=dict(inputs=pins(),files={})
    for name in t.NAMES[1:]:
        data=collect(name)
        b.save(dest(name),zlib.compress(encoded(data)))
        seal['files'][name]=dict(n=len(data),sha256=digest(dest(name)))
    check(pins()==seal['inputs'])
    b.save(SEAL,(json.dumps(seal,sort_keys=True,indent=2)+'\n').encode())


if __name__=='__main__':
    run()
