"""448. Matched changes in ordinary scheduling with a local completion journal.

The classifier only sees the stream accepted by capture448.frames. The
routine job table and its SQL receipt trigger are not accessible to it.
Each variant requests the same two reports for each of two clients.
"""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product, zip_longest
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture448 import ARMS, fit, frames, require

# ! models a failed session request. Each subsequent O obtains a session.
# Client 1 is unchanged. Only the start of client 0's first report varies.
PREFIX = dict(base="GO", repeat="GGO", restart="G!GO", resume="G!O",
              cached="O", twice="G!!O", refresh="GOG")
ORDERS = ("DC", "CD")


def script(order, variant):
    first, second = order
    if variant == "reverse":
        return "GO"+second+"GO"+first+"GO"+first+"GO"+second
    if variant == "shared":
        return "GO"+order+"GO"+first+"GO"+second
    return PREFIX[variant]+first+"GO"+second+"GO"+first+"GO"+second


def run(db, left, right, lead, overlap):
    db.execute("delete from receipt")
    db.execute("delete from delivered")
    stream, audit = [], []
    active = [False, False]
    count = [0, 0]
    for pair in zip_longest(left, right):
        waits = []
        for lane in (lead, 1-lead):
            action = pair[lane]
            if action is None:
                continue
            op, status = ("O", 401) if action == "!" else (action, 200)
            stream.append((op, status, False))
            audit.append((lane, op, status, count[lane]))
            if op == "O":
                active[lane] = status == 200
            if op in ORDERS[0]:
                require(active[lane])
                batch = count[lane] // 2
                db.execute(
                    "insert into delivered select ?, ?, kind, value from resource where kind=?",
                    (lane, batch, op))
                count[lane] += 1
            reply = (None, status, lane)
            if overlap == "serial":
                stream.append(reply)
            else:
                waits.append(reply)
        stream.extend(waits[::-1] if overlap == "reverse" else waits)

    # Exact item, content, batch and recipient must match. Duplicate
    # consumption also violates the destination's primary key constraint.
    actual = db.execute("select * from receipt order by 1,2,3").fetchall()
    required = db.execute("select * from plan order by 1,2,3").fetchall()
    require(len(required) == 8 and actual == required and count == [4, 4])
    views = list(frames(stream))
    require(views == list(frames(stream, flip=1)))
    return audit, views


def cases():
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
        create table resource(kind text primary key, value text);
        insert into resource values('C','catalogue'), ('D','description');
        create table plan(client, batch, kind, value);
        insert into plan select c.id,b.id,r.kind,r.value
            from (select 0 as id union all select 1) c
            cross join (select 0 as id union all select 1) b
            cross join resource r;
        create table delivered(client,batch,kind,value,primary key(client,batch,kind));
        create table receipt(client,batch,kind,value);
        create trigger after_delivery after insert on delivered
            begin insert into receipt values(new.client,new.batch,new.kind,new.value); end;
        """)
        for a,b,lead,mode in product(ORDERS,ORDERS,(0,1),("serial","forward","reverse")):
            for tag in (*PREFIX,"reverse","shared"):
                audit, views = run(db, script(a,tag), script(b,"base"), lead, mode)
                yield tag, mode, audit, views


def tally(cell, lane, outputs):
    cell["n"] += 1
    for name,(m0,m1) in zip(ARMS,outputs,strict=True):
        known = (m0,m1)[lane]
        require(known and 0 < (m0|m1) < 64)
        for label,mask in (("bound",known),("union",m0|m1)):
            cell[label+"_"+name+"_h"] += int(mask == 1)
            cell[label+"_"+name+"_e"] += int(not mask & 1)


def experiment():
    model, training = fit()
    trials = list(cases())
    model.prepare(x for _,_,_,views in trials for v in views for row in v for x in row)
    counts, cells = Counter(), {}
    for tag,mode,audit,views in trials:
        counts[tag] += 1
        table = cells.setdefault(tag,defaultdict(Counter))
        for (lane,op,status,k),v in zip(audit,views,strict=True):
            outputs = model.issue(v)
            side = "other" if lane else "changed"
            tally(table[side],lane,outputs)
            if not lane:
                if op in ORDERS[0]:
                    tally(table["read"],lane,outputs)
                    tally(table["read_"+mode],lane,outputs)
                    tally(table["read_"+str(k)],lane,outputs)
                elif op == "O" and not k and status == 200:
                    tally(table["first_open"],lane,outputs)
    for tag,table in cells.items():
        require(counts[tag] == 24 and table["read"]["n"] == 96
                and table["first_open"]["n"] == 24 and table["other"]["n"] == 288)
        for cell in table.values():
            for bind in ("bound","union"):
                for m in ARMS:
                    base = bind+"_"+m
                    require(cell[base+"_h"]+cell[base+"_e"] <= cell["n"])
    return dict(training=training,trials=counts,receipts=sum(counts.values())*8,groups=cells)


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    result = experiment()
    path = HERE/"routine448.json"
    if sys.argv[1] == "--collect":
        with path.open("x", encoding="utf8",newline="\n") as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write("\n")
    require(result == json.loads(path.read_text(encoding="utf8")))
    print(sum(result["trials"].values()), result["receipts"])
    for tag,table in result["groups"].items():
        print(tag, [(k,v["n"],v["bound_paired_h"],v["bound_paired_e"],v["union_paired_h"],v["union_paired_e"])
                    for k,v in table.items() if k in ("changed","first_open","read","other")])
