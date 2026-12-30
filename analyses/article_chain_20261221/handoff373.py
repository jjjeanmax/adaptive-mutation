"""One local, read-only observer. No network activity, external mail or real files."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from random import Random
import sqlite3
import sys
import time
from time import perf_counter_ns as now

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / "experiments" / "article2-attack-state-lab-v02"
sys.path[:0] = [str(HERE), str(LAB)]
from workflow_phase_review import task_lineage as link, task_service as service
from workflow_phase_review import task_secondary as sec, task_assignment as owner
from workflow_phase_review.task_route_pairs import Snapshot, RoutePolicy
from workflow_phase_review.task_replay import TaskPhaseObserver, QUEUE
from workflow_phase_review.evaluate import require
from workflow_queue_lineage.method import TARGET_DEPTH


ROUTES = RoutePolicy("mandate", "final", "ledger", 250_000_000)
SOURCE = dict(owner=owner.OPERATION, runtime=owner.EXECUTION, client=service.REQUEST,
              response=service.RESULT, net=service.MAP, assets=service.RESOURCE,
              returned=sec.RETURN_FIELDS, action=sec.SECONDARY_RESULTS, queue=QUEUE,
              orders=link.ORDERS, incident=link.ANCHORS, worker=link.RUNTIME,
              dispatch=link.DISPATCH, audit=link.AUDIT)
REG = {k:dict(kinds=[v], max_age_ns=250_000_000) for k,v in SOURCE.items()}
REG["owner"]["without_purpose"] = True
MODES = ("full", "no_final", "no_ledger")
CASES = ("normal", "extra", "swap", "late")
SCENARIOS = [(k, b) for k in CASES for b in (False, True)] + [
    ("substitute", False), ("repeat", False)]
TIMEOUT = 250_000_000


def checksum(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",",":"),
                             allow_nan=False).encode()).hexdigest()


def key_for(doc):
    return ("node","session","epoch",doc,"perf","job")


def receive(observer, source, stamp, **kwargs):
    body = dict(binding=list(observer.key[:5]), task_id=observer.key[5],
                kind=SOURCE[source], source_id=source, asof_ns=stamp, **kwargs)
    observer.receive("e-"+source, source, body, now())


def capture(key, pre, stamp, read, used, cut, key_value, value, query, hits, posted, rows):
    """Only take the executed partial operation and the three observed snapshots."""
    observer = TaskPhaseObserver(key, REG, measured_work=True, route_policy=ROUTES)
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
        audit=[dict(identity,observed_ns=cut,input_digest=rows["audit"][0],
                    found_ids=rows["audit"][1],write_id=rows["audit"][2])],
        orders=[dict(root="root",ticket="normal-order",approved_ns=pre)],
        incident=[],
        worker=[dict(root="root",process="process",started_ns=stamp,isolated=True)],
        dispatch=[dict(root="root",job="job",sent_ns=pre,exclusive=True)])
    for src, items in frames.items():
        receive(observer,src,cut,items=items,complete=True,**work)
    receive(observer,"queue",cut,items=[dict(operation_id="op",resource_kind="file",
            admitted_units=TARGET_DEPTH,remaining_units=TARGET_DEPTH-1)],complete=True)
    links = {src:Snapshot(key,"op",1,cut,now(),True,view)
             for src,view in rows.items() if src!="audit" and view is not None}
    tick = now()
    answer = observer.decide(tick,route_frames=links)
    return answer, tick, now()


def db():
    conn = sqlite3.connect(":memory:",isolation_level=None)
    conn.executescript("""
        create table source(doc text, part integer, key_value integer, body integer, revision integer,
                            primary key(doc,part));
        create table inbox(doc text, rev integer, sink text, val integer);
        create table links(k integer, found text);
        create table retained(value integer);
        create table balances(doc text, rev integer, sink text, previous integer);
        create table lookup(k integer, found text);
        create table log(k integer, found text, val integer);
    """)
    return conn


def perform(conn, sink, block, mode, kind, scenario, side, watched):
    doc, other, x, y, z, k, v, companion = block
    identity = key_for(doc)
    a = z if scenario=="substitute" else x
    expected = ((doc,1,a), (other,1,y))
    allow = tuple(edge+(scenario=="repeat",) for edge in expected)
    wiring = list(expected)
    if scenario=="extra":
        wiring.append((doc,1,z))
    elif scenario=="swap":
        wiring = [(doc,1,y),(other,1,x)]
    for table in ("inbox","links","retained","lookup","balances"):
        sink.execute("delete from "+table)
    for table in ("source","lookup","log"):
        conn.execute("delete from "+table)
    sink.executemany("insert into balances values(?,?,?,?)",
                     [edge+(int(scenario=="repeat"),) for edge in expected])
    conn.executemany("insert into source values(?,?,?,?,?)",
                     [(d,j,p+j,q+j,1) for d,p,q in ((doc,k,v),(other,k+1,companion))
                      for j in range(TARGET_DEPTH)])
    conn.execute("insert into lookup values(?,?)",(k,other))
    sink.execute("insert into lookup values(?,?)",(k,other))
    pre = now()
    page_count = conn.execute("select count(*) from source where doc=?",(doc,)).fetchone()[0]
    require(page_count==3,"wrong queue depth")
    start = now()
    key_value, value = conn.execute("select key_value,body from source where doc=? and part=0",(doc,)).fetchone()
    read = now()
    if kind=="search":
        hits = [r[0] for r in conn.execute("select found from lookup where k=?",(key_value,))]
        query, posted = checksum(key_value), None
        conn.execute("insert into log values(?,?,null)",(key_value,hits[0]))
    else:
        query, hits, posted = None, None, checksum(value)
        conn.execute("insert into log values(null,null,?)",(value,))
    used = now()
    key1, name1, saved = conn.execute("select k, found, val from log").fetchone()
    audit = ((checksum(key1),[name1],None) if saved is None else (checksum(saved),None,"entry"))
    versions = dict(conn.execute("select doc,revision from source where part=0"))
    need = tuple((d,r,s,versions[d],last) for d,r,s,last in sink.execute(
        "select doc,rev,sink,previous from balances order by doc"))
    rows = dict(mandate=allow, ledger=need if mode!="no_ledger" else None,
                final=tuple(wiring) if mode!="no_final" else None, audit=audit)
    cut = now()
    if watched:
        row, tick, at = capture(identity,pre,start,read,used,cut,key_value,value,query,hits,posted,rows)
    else:
        row, tick, at = None, None, None
    if k%2:
        time.sleep(.002)
    if scenario=="late":
        wiring = [(doc,1,y),(other,1,x)]
    # Full result of this operation is independently visible at the receiver.
    material = {doc:key_value if hits else value, other:companion}
    pending = [e+(material[e[0]],) for e in wiring]
    target = now()
    sink.executemany("insert into inbox values(?,?,?,?)",pending)
    if side:
        if hits:
            sink.execute("insert into links select i.val,l.found from inbox i join lookup l "
                         "on i.val=l.k where i.doc=? limit 1",(doc,))
        else:
            sink.execute("insert into retained select val from inbox where doc=? limit 1",(doc,))
    side_effects = [sink.execute("select * from "+t+" order by 1,2").fetchall()
                    for t in ("inbox","links")]
    side_effects.append(sink.execute("select * from retained").fetchall())
    # No operation, phase, case or eventual receipt identifiers are returned to inference.
    if not watched:
        return target-start, side_effects
    return (at-start,target-start,at-tick,row["phases"],row["prior_phases"],
            row["route_status"],row["route_reason"],checksum([identity,key_value,value,rows,query,hits,posted])), side_effects

def build(n, seed):
    rng = Random(seed)
    rows, reference = [], []
    def label():
        return str(rng.getrandbits(96))
    blocks = [tuple(label() for _ in range(5))+(2*rng.randint(10,10**7)+i%2,
              rng.randint(10**8,2*10**8),rng.randint(3*10**8,4*10**8)) for i in range(n)]
    plan = list(product(range(n),MODES,("search","copy"),SCENARIOS))
    rng.shuffle(plan)
    conn, sink = db(), db()
    try:
        for i,mode,kind,(scenario,side) in plan:
            pair = {}
            first = rng.getrandbits(1)
            for live in (first,1-first):
                pair[live] = perform(conn,sink,blocks[i],mode,kind,scenario,side,live)
            rows.append((pair[1][0],pair[0][0]))
            reference.append((i,mode,kind,scenario,side,first,blocks[i],pair[0][1],pair[1][1]))
    finally:
        conn.close()
        sink.close()
    return rows, reference
