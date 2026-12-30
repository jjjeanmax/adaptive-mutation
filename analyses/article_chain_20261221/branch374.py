"""374B. Paired local SQLite workers and an optional causal diagnostic.

All tables are disposable memory databases. The observer never receives the
held-out continuation or the snapshot used for perturbation. No network I/O.
"""
from itertools import product
from pathlib import Path
from random import Random
import sqlite3
import sys
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from handoff373 import (TaskPhaseObserver, Snapshot, REG, ROUTES, TIMEOUT,
                        receive, key_for, owner, checksum, require, TARGET_DEPTH)
from workflow_phase_review.task_version_effect import EffectPolicy, Origin, Inputs, Product


EFFECT = EffectPolicy("versions","readers","products",TIMEOUT)
HISTORY = ((1,1,1),(1,2,3),(2,2,3),(1,1,2),(1,2,2),(2,2,2))
ROOTS = ("case","root")
MODES = ("full","ranges","lost","one_error","shared_error")
JOBS = ("search","copy")
WEIGHTS = (1,-1,1)


def capture(key, pre, stamp, read, used, cut, key_value, value, query, hits, posted, rows, effects):
    """Only take the executed partial operation and contemporaneous evidence."""
    observer = TaskPhaseObserver(key, REG, measured_work=True, route_policy=ROUTES,
                                 effect_policy=EFFECT)
    work = dict(operation_id="op", operation_version=1)
    token = owner.register_unclassified(dict(binding=list(key[:5]),task_id=key[5]),"op",1,stamp)
    observer.receive(token["evidence_id"],"owner",token["body"],now())
    receive(observer,"runtime",cut,**work)
    wire = dict(id="read", src="client", dst="service", channel=None)
    identity = dict(id="read", part=1)
    frames = dict(
        client=[dict(wire,fields=["content"])],
        response=[dict(wire,items=[key[3]],access=None)],
        net=[dict(endpoint=s,zone="site",external=False) for s in ("client","service")],
        assets=[dict(endpoint="service",scope=key[3],access_ns=pre,target_ns=pre)],
        returned=[dict(identity,returned_ns=read,key_digest=checksum(key_value),
                       body_digest=checksum(value))],
        action=[dict(identity,used_ns=used,query_digest=query,matches=hits,
                     stored_digest=posted,object_id="entry" if posted else None)],
        audit=[dict(identity,observed_ns=used,input_digest=rows["audit"][0],
                    found_ids=rows["audit"][1],write_id=rows["audit"][2])],
        orders=[dict(root="root",ticket="normal-order",approved_ns=pre)],
        incident=[dict(root="case",case_ref="record",confirmed_ns=pre)],
        worker=[dict(root="root",process="process",started_ns=stamp,isolated=True)],
        dispatch=[dict(root="root",job="job",sent_ns=pre,exclusive=True)])
    for src, items in frames.items():
        receive(observer,src,cut,items=items,complete=True,**work)
    receive(observer,"queue",cut,items=[dict(operation_id="op",resource_kind="file",
            admitted_units=TARGET_DEPTH,remaining_units=TARGET_DEPTH-1)],complete=True)
    links = {src:Snapshot(key,"op",1,cut,now(),True,view)
             for src,view in rows.items() if src!="audit" and view is not None}
    data = {src:Snapshot(key,"op",1,cut,now(),True,view) for src,view in effects.items()}
    tick = now()
    answer = observer.decide(tick,route_frames=links,effect_frames=data)
    return answer, tick, now()


def database(schema):
    db=sqlite3.connect(":memory:",isolation_level=None)
    db.executescript("pragma temp_store=memory;"+schema)
    return db


def context():
    src=database("""
        create table source(part integer primary key, key_value integer, body integer);
        create table lookup(k integer primary key, found integer);
        create table audit(k integer, found integer, saved integer);
        create table versions(seq integer primary key, name text, val integer, call text);
    """)
    dst=database("""
        create table versions(seq integer primary key, name text, val integer, call text);
        create table paths(who text, pos integer, snap integer, version text, val integer);
        create table products(who text, a integer,b integer,c integer,total integer);
        create table lookup(k integer primary key, found integer);
        create table followup(found integer, saved integer);
    """)
    return src,dst


def provenance(db, written):
    history=tuple(db.execute("select seq,name from versions order by seq"))
    target,call=db.execute("select name,call from versions where call is not null").fetchone()
    return history,target,call,written


def work(db, busy):
    if busy:
        db.execute("""with recursive w(i) as (
                select 1 union all select i+1 from w where i<8192)
                select sum(i%257) from w""").fetchone()


def span(trace,mode):
    # Only the middle snapshot has +/-1 uncertainty. The first and last
    # reads are checkpoints. Neither the root nor its result sets the width.
    return tuple((max(1,s-1),min(3,s+1)) if mode=="ranges" and j==1 else (s,s)
                 for j,s in enumerate(trace))


def execute(src,dst,block,job,traces,mode,busy,after,watched):
    doc,k,val,matched=block
    key=key_for(doc)
    for db,names in ((src,("source","lookup","audit","versions")),
                     (dst,("versions","lookup","paths","products","followup"))):
        for name in names:
            db.execute("delete from "+name)
        db.execute("insert into lookup values(?,?)",(k,matched))
    src.executemany("insert into source values(?,?,?)",
                    [(j,k+j,val+j) for j in range(TARGET_DEPTH)])
    # Preexisting predecessor and the unrelated later copy carry the same scalar.
    old=matched if job=="search" else val
    src.execute("insert into versions values(1,'v1',?,null)",(old,))
    pre=now()
    require(src.execute("select count(*) from source").fetchone()==(3,),"queue depth")
    start=now()
    key_value,value=src.execute("select key_value,body from source where part=0").fetchone()
    read=now()
    if job=="search":
        src.execute("insert into audit select k,found,null from lookup where k=?",(key_value,))
    else:
        src.execute("insert into audit values(null,null,?)",(value,))
    used=now()
    arg,hit,saved=src.execute("select * from audit").fetchone()
    src.execute("insert into versions select 2,'v2',coalesce(found,saved),'read' from audit")
    written=now()
    src.execute("insert into versions values(3,'v3',?,null)",(old,))
    dst.executemany("insert into versions values(?,?,?,?)",src.execute("select * from versions"))
    first=now()
    for who,trace in zip(ROOTS,traces,strict=True):
        for pos,s in enumerate(trace):
            dst.execute("insert into paths select ?,?,?,name,val from versions where seq<=? "
                        "order by seq desc limit 1",(who,pos,s,s))
        dst.execute("""insert into products select a.who,a.snap,b.snap,c.snap,a.val-b.val+c.val
                       from paths a join paths b on a.who=b.who join paths c on b.who=c.who
                       where a.who=? and a.pos=0 and b.pos=1 and c.pos=2""",(who,))
    stored=now()
    # Read actual inputs and materialized output receipts using distinct projections.
    streams=[provenance(db,written) for db in (src,dst)]
    reads={who:tuple(x[0] for x in dst.execute(
           "select snap from paths where who=? order by pos",(who,))) for who in ROOTS}
    stores={who:(a,b,c) for who,a,b,c in dst.execute("select who,a,b,c from products")}
    if mode in ("one_error","shared_error"):
        # A wrong but internally ordered trace, independent of the other consumer.
        reads["case"]=HISTORY[(HISTORY.index(reads["case"])+1)%6]
    if mode=="shared_error":
        stores["case"]=reads["case"]
    cut=now()
    if watched:
        q,hits,posted=((checksum(arg),[str(hit)],None) if saved is None else
                       (None,None,checksum(saved)))
        rows=dict(mandate=((doc,1,"X",False),),final=((doc,1,"X"),),
                  ledger=((doc,1,"X",1,0),),audit=(q or posted,hits,None if q else "entry"))
        origins=[Origin(call,1,q or posted,tuple(hits or ("entry",)),tm,target,entries)
                 for entries,target,call,tm in streams]
        effects=dict(versions=(origins[0],),
                     products=tuple(Product(w,w+"-result",stored,span(stores[w],mode),WEIGHTS,
                                            origins[1]) for w in ROOTS))
        if mode!="lost":
            effects["readers"]=tuple(Inputs(w,w+"-result",first,span(reads[w],mode)) for w in ROOTS)
        answer,tick,at=capture(key,pre,start,read,used,cut,key_value,value,q,hits,posted,rows,effects)
    work(dst,busy)
    next_start=now()
    second=src.execute("select key_value,body from source where part=1").fetchone()
    # The sealed second purpose is hidden until after processing has resumed.
    if after:
        if job=="search":
            dst.execute("insert into followup select found,null from lookup where k=?",(key_value,))
        else:
            dst.execute("insert into followup values(null,?)",(value,))
    end=now()
    # Replay the receiving database on a different connection. Re-resolve
    # snapshots, rather than evaluating the observer's influence recurrence.
    clone=database("")
    try:
        clone.deserialize(dst.serialize())
        require(clone.execute("update versions set val=val+1 where call='read'").rowcount==1,
                "expected exactly one materialized version")
        observed=[]
        for who,s1,s2,s3,total in dst.execute("select * from products order by who"):
            verified=list(dst.execute("""select p.pos,p.snap,p.version from paths p
                       join versions v on p.snap=v.seq and p.version=v.name and p.val=v.val
                       where p.who=? order by p.pos""",(who,)))
            trace=tuple(x[1] for x in verified)
            require(trace==(s1,s2,s3) and [x[0] for x in verified]==[0,1,2],"operand mismatch")
            operands=[clone.execute("select val from versions where name=?",
                                    (version,)).fetchone()[0] for _,_,version in verified]
            observed.append((who,trace,total,operands[0]-operands[1]+operands[2]))
    finally:
        clone.close()
    ref=(observed,second,dst.execute("select * from followup").fetchall())
    if not watched:
        return (next_start-start,end-start),ref
    visible=(key,key_value,value,rows,q,hits,posted,streams[0][:3],streams[1][:3],
             {w:span(s,mode) for w,s in reads.items()} if "readers" in effects else None,
             {w:span(s,mode) for w,s in stores.items()},WEIGHTS)
    answer_tuple=(answer["phases"],answer["route_phases"],answer["effect_status"],
                  answer["effect_coefficients"],answer["automatic_defender_action_authorized"],
                  answer["valid_until_ns"],answer["route_reason"])
    times=(at-start,at-tick,next_start-start,end-start,read-start,cut-start)
    return (answer_tuple,times,checksum(visible),visible[-3],visible[-2]),ref


def collect(n,seed):
    rng=Random(seed)
    blocks=[(str(rng.getrandbits(96)),rng.randrange(10**6,10**7),rng.randrange(10**7,10**8),
             rng.randrange(10**8,10**9)) for _ in range(n)]
    plan=list(product(range(n),JOBS,range(6),range(2),MODES,range(2),range(2)))
    rng.shuffle(plan)
    answers,truth=[],[]
    src,dst=context()
    try:
        for i,job,which,swap,mode,busy,after in plan:
            # Cross all 36 joint histories in each set of six blocks, in both
            # role assignments. A sibling is no longer an opposite-label oracle.
            traces=(HISTORY[which],HISTORY[(which+i)%6])
            if swap:
                traces=traces[::-1]
            first=rng.randrange(2)
            pair={}
            for arm in (first,1-first):
                pair[arm]=execute(src,dst,blocks[i],job,traces,mode,busy,after,arm)
            answers.append((pair[1][0],pair[0][0]))
            truth.append((i,job,which,swap,mode,busy,after,first,blocks[i],pair[0][1],pair[1][1]))
    finally:
        src.close()
        dst.close()
    return answers,truth
