"""Previous denied reads as evidence for opening. No current status or auth input."""
from bisect import bisect_right
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture447e import (c, validation, split, training, examples, ReturnVotes, METHODS,
                         require, load, commit, seal_digest)
from phase_opening451 import Opening, MASKS

PAST = (("G",200), ("O",401), ("O",401))
BASE = METHODS.index("returns")


def prepare():
    params,info = training()
    model = ReturnVotes(list(examples()),params[1])
    require(info['training']==37936)
    return model


def seen(model, prefix):
    h = tuple(prefix[-3:])
    short = tuple(x for x in prefix if x[0] is not None)[-3:]
    v = model.issue(short,h,"O")[BASE]
    a = Opening()
    for x in prefix:
        a.complete(*x)
    return a.issue("O",v)


def local(db, job, prefix, model):
    # At the last call the consumer asks for its own weekly report. The
    # input replays archived completions, no network requests are made.
    db.execute("insert into orders values(?,1)",(job,))
    estimates = seen(model,prefix)
    db.execute("""insert into deliveries select job, content from orders join
        documents using(id) where job=?""",(job,))
    require(db.execute("select content from log where job=?",(job,)).fetchall()==[(19,)])
    return estimates


def record(model, role, row, line, db, twins):
    events = [e for e in row["clients"] if e["actor"] == role]
    times = [e["time_s"] for e in events]
    require(times==sorted(times))
    past, short, out = [], (), []
    counters = [Opening() for _ in range(9)]
    prev = 0

    def feed(op,code):
        counters[0].complete(op,code)
        drop = len(past)%8
        for offset in range(8):
            counters[offset+1].complete(op,None if offset==drop else code)
        past.append((op,code))

    for r in line:
        count = bisect_right(times,r[7])
        require(prev <= count < len(events))
        for event in events[prev:count]:
            feed(None,event["status"])
        op = c.a.operation(r)
        history = tuple(past[-3:])
        v = model.issue(short,history,op)[BASE]
        answers = counters[0].issue(op,v)
        lost = [x.issue(op,v)[-1] for x in counters[1:]] if op=="O" else []
        twin = -1
        if op=="O" and short == PAST:
            twin = len(twins)
            a = local(db,twin,past,model)
            require(a == answers)
            modified = [(k,200 if (k,z)==("C",401) else z) for k,z in past]
            twins.append([answers,a,seen(model,modified)])
        out.append((op,any(a is None for a,_ in history),twin,answers,lost))
        # Consume the current status strictly after producing the answers.
        require(r[4]==events[count]["status"])
        feed(op,events[count]["status"])
        short = short[-2:] + ((op,r[4]),)
        prev = count+1
    return out


def capture():
    model = prepare()
    blocks, pins = [],[]
    with closing(sqlite3.connect(":memory:")) as db:
        db.executescript("""
        create table documents(id primary key,content);
        insert into documents values(1,19);
        create table orders(job primary key,id);
        create table deliveries(job primary key,content);
        create table log(job primary key,content);
        create trigger posted after insert on deliveries
            begin insert into log values(new.job,new.content); end;
        """)
        for group, records in (("validation", validation()), ("test", split(False))):
            start = 0
            twins = []
            db.executescript("delete from log;delete from orders;delete from deliveries;")
            for src,key,row,lines in records:
                out = [record(model,role,row,line,db,twins)
                       for role,line in zip(c.ref.ACTORS,lines,strict=True)]
                data = [group,src,key,out,twins[start:]]
                pins.append(seal_digest(data))
                blocks.append((zlib.compress(json.dumps(data,separators=(',',':')).encode(),1),lines))
                start = len(twins)
            require(db.execute("select count(*) from log").fetchone()==(len(twins),))
        controls = {}
        # Repeat twice, at the beginning or after a completed report.
        denied, opened, refused = ("C",401),("O",200),("O",401)
        patterns = dict(zero=(),one=(denied,),two=(denied,denied),
                        reset=(denied,opened,denied),late=(refused,denied,denied))
        for name, prefix in patterns.items():
            controls[name] = []
            for lead in ((), (opened,("C",200))):
                for size in range(1,9):
                    trace = lead + (("D",200),)*size + prefix + PAST
                    job = ("task"+name+str(len(controls[name])))
                    controls[name].append(local(db,job,trace,model))
        pins.append(seal_digest(controls))
        require(len(blocks)==324 and db.execute("select count(*) from log").fetchone()==(len(twins)+80,))
    return pins,blocks,controls


def add(table,tag,values,q,names=MASKS):
    t = table.setdefault(tag,{})
    bit = 1<<q
    for name,v in zip(names,values,strict=True):
        a = t.setdefault(name,[0,0,0])
        a[0]+=1
        a[1]+=int(v==bit)
        a[2]+=int(not v&bit)


def score(pins,blocks,controls):
    tables = {}
    offsets = tuple(map(str,range(8)))
    for (blob,lines),pin in zip(blocks,pins[:-1],strict=True):
        data = json.loads(zlib.decompress(blob))
        require(seal_digest(data)==pin)
        group,src,_,out,twins = data
        parts = [tables.setdefault(k,{}) for k in (group,group+"_"+src)]
        index = 0
        for line,answers in zip(lines,out,strict=True):
            prev = None
            for r, (op,gap,twin,masks,lost) in zip(line,answers,strict=True):
                q = r[6]
                phase = "q"+str(q)
                tags = ["all",phase]
                change = prev is not None and prev != q
                prev = q
                if change:
                    tags += ["change","change_"+phase]
                if gap:
                    tags += ["gap" if k=="all" else "gap_"+k for k in tags]
                if op=="O":
                    tags.append("open_"+phase)
                for table in parts:
                    for tag in tags:
                        add(table,tag,masks,q)
                    if lost:
                        add(table,"loss_"+phase,lost,q,offsets)
                        if change:
                            add(table,"loss_change_"+phase,lost,q,offsets)
                if twin >= 0:
                    orig,normal,altered = twins[index]
                    require(orig==normal==masks and q==2 and op=="O")
                    index += 1
                    for table in parts:
                        add(table,"repeated",orig,q)
                        add(table,"ordinary_copy",normal,0)
                        add(table,"denials_removed",altered,q)
                        add(table,"loss_repeated",lost,q,offsets)
                        for name,a,b in zip(MASKS,orig,normal,strict=True):
                            pair = table.setdefault("pairs",{}).setdefault(name,[0,0,0])
                            pair[0] += 1
                            pair[1] += int(a==4 and b==1)
                            pair[2] += int(not a&4 or not b&1)
        require(len(twins)==index)
    require(seal_digest(controls)==pins[-1])
    local_scores = {}
    for tag, values in controls.items():
        for v in values:
            add(local_scores,tag,v,0)
    old = load("results447e.json")["metrics"]
    for k,t in tables.items():
        for tag in old[k]:
            if tag in t:
                z = old[k][tag]["returns"]
                require(t[tag]["returns"] == [z["n"],z["h"],z["e"]])
    require(tables["test"]["repeated"]["returns"][0]==602)
    return dict(metrics=tables,ordinary=local_scores)


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    create = sys.argv[1]=="--collect"
    path = HERE/"results451.json"
    require(not create or not path.exists())
    pins,blocks,controls = capture()
    info = dict(methods=list(MASKS),archives=len(blocks),new_controls=80)
    seal = commit(pins,info,"seal451.json") if create else load("seal451.json")
    require(seal["observations"]==seal_digest(pins) and seal["blocks"]==len(pins)
            and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**score(pins,blocks,controls))
    if create:
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write("\n")
    require(load("results451.json")==doc)
    print("verified",doc["metrics"]["test"]["repeated"],doc["ordinary"]["two"])
