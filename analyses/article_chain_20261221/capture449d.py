"""449D. Support of completed histories, with an intervention on retry position."""
from collections import Counter
from contextlib import closing
from itertools import product
import json
from pathlib import Path
import sqlite3
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture449c as previous
from capture449c import runner, scenarios, require, commit, seal_digest, load, cases
from capture442b import read_set
from phase_support449 import Support
from routine448 import run, ORDERS, script


def additional():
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
        for order,other,lead,mode in product(ORDERS,ORDERS,(0,1),("serial","forward","reverse")):
            for n in (1,2,3):
                items = ["GO"+k for k in order*2]
                items[n] = "G!!O"+items[n][-1]
                audit,_ = run(db,"".join(items),script(other,"base"),lead,mode)
                yield n,audit


def capture():
    now, verify, _ = runner()
    lines = [line for *_,lanes in read_set("train") for line in lanes]
    gate = Support(lines)
    support = Counter()
    for line in lines:
        for i,(op,_,q) in enumerate(line):
            if op=="O" and tuple(r[:2] for r in line[max(0,i-3):i])==(
                    ("G",200),("O",401),("O",401)):
                support[str((i>3,q))]+=1
    require(support=={"(True, 2)":108})

    def issue(a,b,op,count,timer):
        values = now(a,b,op,count,False)
        return values + gate.issue(a.history,op,values[0],values[2])

    blocks, ordinary, retries, pins = [],[],[],[]
    for row,histories,streams in scenarios():
        lookup = {i:j for j,line in enumerate(histories) for i,*_ in line}
        answers = {}
        for name,(events,ids) in streams.items():
            val = previous.route(issue,events,ids,lookup,False)
            for i,mask in val.items():
                if name!="observed" and (name!="swap" or lookup[i]):
                    require(mask==answers["observed"][i])
            answers[name] = val
            pins.append(seal_digest([[i,*val[i]] for i in sorted(val)]))
        blocks.append((row,histories,answers))

    def local(audit):
        cl = [(previous.Client(),previous.Client()) for _ in range(2)]
        counter = [0,0]
        answers = []
        for lane,op,code,_ in audit:
            counter[lane] += 1
            a,b = cl[lane]
            answers.append(issue(a,b,op,counter[lane],False))
            a.complete(code,False)
            b.complete(code if counter[lane]%8 else None,False)
        return answers

    for tag,mode,audit,_ in cases():
        out = local(audit)
        ordinary.append((tag,audit,out))
        pins.append(seal_digest([tag,mode,out]))
    for n,audit in additional():
        out = local(audit)
        retries.append((n,audit,out))
        pins.append(seal_digest([n,out]))
    verify()
    require(len(pins)==528)
    return blocks, ordinary, retries, pins, dict(strict=len(gate.strict),loose=len(gate.loose))


def evaluate(blocks, ordinary, retries, methods):
    prev = load("results449c.json")
    saved = previous.MODES
    previous.MODES = methods
    try:
        d = previous.score(blocks, ordinary)
        for group in ("tables","ordinary"):
            for name,t in prev[group].items():
                require(all(d[group][name][m]==v for m,v in t.items()))
        require(all(d["matched"][m]==v for m,v in prev["matched"].items()))
        retry = previous.table()
        for n,audit,answers in retries:
            for (lane,op,status,k),masks in zip(audit,answers,strict=True):
                if lane:
                    continue
                groups = ["changed"]
                if k==n and op=="O" and status==200:
                    groups.extend(["opened","opened_"+str(n)])
                if k==n and op in "CD":
                    groups.extend(["read","read_"+str(n)])
                previous.add(retry,groups,masks,0)
        for m,t in retry.items():
            require(t["opened"][0]==t["read"][0]==72 and t["changed"][0]==1008)
            for name in ("opened","read"):
                require(list(map(sum,zip(*(t[name+"_"+str(n)] for n in (1,2,3)))))==t[name])
        return dict(**d,retries=retry)
    finally:
        previous.MODES = saved


if __name__=="__main__":
    require(sys.argv[1:] in (["--collect"],["--verify"]))
    methods = previous.MODES + ("fallback","loose","strict")
    blocks,ordinary,retries,pins,info = capture()
    info.update(methods=list(methods),extra=len(retries))
    if sys.argv[1]=="--collect":
        require(not (HERE/"results449d.json").exists())
        seal = commit(pins,info,"seal449d.json")
    else:
        seal = load("seal449d.json")
    require(seal["observations"]==seal_digest(pins) and seal["blocks"]==len(pins)
            and all(seal[k]==v for k,v in info.items()))
    doc = dict(seal=seal,**evaluate(blocks,ordinary,retries,methods))
    if sys.argv[1]=="--collect":
        with (HERE/"results449d.json").open("x",encoding="utf-8",newline="\n") as f:
            json.dump(doc,f,sort_keys=True,indent=1)
            f.write("\n")
    require(doc==load("results449d.json"))
    for m in methods:
        print(m,doc["tables"]["observed"][m]["first"],doc["ordinary"]["twice"][m]["first_open"],
              doc["retries"][m]["opened"],doc["retries"][m]["read"])
