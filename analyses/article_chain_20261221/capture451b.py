"""Evaluate histories of compatible completions without guessing the calling line."""
from contextlib import closing
from pathlib import Path
import json
import sqlite3
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture451 import (prepare, c, PAST, commit, seal_digest, load, require, validation, split)
from capture440 import sequence
from phase_continuation451 import MASKS, History, Rule, Pending


def completions(row):
    # Produce a stream with times only for the subsequent alignment check.
    queue = Pending()
    returns = [[], []]
    for t, index, e in sequence(row):
        if index is None:
            lane = c.ref.ACTORS.index(e["actor"])
            options = queue.finish(lane, e["status"])
            returns[lane].append((t, options, e["status"]))
        else:
            queue.append(c.operation(e), e["status"])
    require(queue.states == {(None, None)})
    return returns


def seen(rule, prefix, modify=False):
    a = History(rule)
    for options, status in prefix:
        if modify and options == (False, ("C",)) and status == 401:
            status = 200
        a.finish(options, status)
    return a.issue("O")


def local(db, job, prefix, rule):
    db.execute("insert into orders values(?,1)", (job,))
    estimates = seen(rule, prefix)
    db.execute("""insert into deliveries select job, content from orders join
        documents using(id) where job=?""", (job,))
    require(db.execute("select content from log where job=?", (job,)).fetchall() == [(19,)])
    return estimates


def record(rule, events, line, db, twins):
    past, out = [], []
    state = History(rule)
    pos = 0
    for r in line:
        stats = [0,0]
        while pos < len(events) and events[pos][0] < r[7]:
            _, options, status = events[pos]
            require(options[0])
            stats[len(options[1])-1] += 1
            state.finish(options, status)
            past.append((options, status))
            pos += 1
        op = c.a.operation(r)
        masks = state.issue(op)
        gap = any(k is None for k, _ in state.h)
        twin = -1
        if op == "O" and state.short == PAST:
            twin = len(twins)
            a = local(db, twin, past, rule)
            require(a == masks)
            twins.append([masks, a, seen(rule, past, True)])
        out.append((op, gap, twin, masks, stats))
        # The current completion is for alignment and later estimates only.
        stamp, options, status = events[pos]
        require(stamp > r[7] and options == (False, (op,)) and status == r[4])
        state.finish(options, status)
        past.append((options, status))
        pos += 1
    return out


def capture():
    model = Rule(prepare())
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
                out = [record(model,events,line,db,twins)
                       for events,line in zip(completions(row),lines,strict=True)]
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
                    controls[name].append(local(db,job,[((False,(k,)),z) for k,z in trace],model))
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
    counts = {}
    for (blob,lines),pin in zip(blocks,pins[:-1],strict=True):
        data = json.loads(zlib.decompress(blob))
        require(seal_digest(data)==pin)
        group,src,_,out,twins = data
        parts = [tables.setdefault(k,{}) for k in (group,group+"_"+src)]
        index = 0
        for lane,(line,answers) in enumerate(zip(lines,out,strict=True)):
            prev = None
            for r, (op,gap,twin,masks,stats) in zip(line,answers,strict=True):
                q = r[6]
                phase = "q"+str(q)
                tags = ["all",phase]
                change = prev is not None and prev != q
                prev = q
                if change:
                    tags += ["change","change_"+phase]
                if lane == 0:
                    tags.append("routine")
                if gap:
                    tags += ["gap" if k=="all" else "gap_"+k for k in tags]
                if op=="O":
                    tags.append("open_"+phase)
                for table in parts:
                    for tag in tags:
                        add(table,tag,masks,q)
                z = counts.setdefault(group,[0,0])
                z[0] += stats[0]
                z[1] += stats[1]
                if twin >= 0:
                    orig,normal,altered = twins[index]
                    require(orig==normal==masks and q==2 and op=="O")
                    index += 1
                    for table in parts:
                        add(table,"repeated",orig,q)
                        add(table,"ordinary_copy",normal,0)
                        add(table,"denials_removed",altered,q)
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
    old = load("results451.json")
    for k,t in tables.items():
        for tag,values in t.items():
            if tag not in ("routine","gap_routine"):
                for m in MASKS[:2]:
                    require(values[m] == old["metrics"][k][tag][m])
    for tag,values in local_scores.items():
        for m in MASKS[:2]:
            require(values[m] == old["ordinary"][tag][m])
    require(counts["test"] == [386,1934])
    require(tables["test"]["repeated"]["returns"][0]==602)
    return dict(metrics=tables,ordinary=local_scores,ambiguous=counts)


if __name__ == "__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    create = sys.argv[1]=="--collect"
    path = HERE/"results451b.json"
    require(not create or not path.exists())
    pins,blocks,controls = capture()
    info = dict(methods=list(MASKS),archives=len(blocks),new_controls=80)
    seal = commit(pins,info,"seal451b.json") if create else load("seal451b.json")
    require(seal["observations"]==seal_digest(pins) and seal["blocks"]==len(pins)
            and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**score(pins,blocks,controls))
    if create:
        with path.open("x", encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write("\n")
    require(load("results451b.json")==doc)
    print("verified",doc["metrics"]["test"]["repeated"],doc["ordinary"]["two"])
