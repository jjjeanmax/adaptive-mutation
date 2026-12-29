"""Audit the sealed sample for earlier receipts, ties and representation changes."""
import json
import sys
from pathlib import Path
from collections import Counter

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture324 as t


def check_one(db,root,name,seal):
    # Reconstruct the client card from the first service receipt directly.
    # This is deliberately separate from iteration over assistant tool calls.
    path = t.local_path(root,name)
    t.check(t.digest(path)==seal['sha256'])
    cards = {}
    for line in path.read_bytes().splitlines():
        k,at,user,card,v,ps = json.loads(line)
        cards[k] = (at,card)
    checked = Counter()
    q = """select account,task_id,real_ts,action,exit_code,args from read_parquet(?)
        where service='gitlab' and action='get_mr'
        qualify row_number() over(partition by account,task_id order by real_ts)=1"""
    first = {}
    for user,sid,at,op,ex,raw in db.execute(q,[list(t.local(root,name,'audit'))]).fetchall():
        k = t.hashed([user,sid])
        if k in cards:
            t.check(k not in first and ex==0 and at==cards[k][0])
            first[k] = t.parse(raw)
    t.check(first.keys()==cards.keys())
    normalized = {}
    seen = set()
    for user,sid,seq in t.transcripts(db,root,name):
        k = t.hashed([user,sid])
        if k not in cards:
            continue
        t.check(k not in seen)
        seen.add(k)
        i = next(i for i,m in enumerate(seq) if m['role']=='tool' and m['op']=='gitlab.get_mr')
        receipt = seq[i]
        prev = seq[i-1]
        t.check(i>0 and prev['role']=='assistant' and t.single(prev))
        c = t.parse(prev['calls'])[0]
        t.check(c['function']['name']=='gitlab.get_mr' and receipt['token']==c['id'])
        args = c['function']['arguments']
        if type(args) is str:
            args = t.parse(args)
        t.check(t.canonical(args)==t.canonical(first[k]))
        data = t.parse(receipt['output'])
        t.check(t.hashed([args,data])==cards[k][1])
        normalized.setdefault(t.hashed([t.canonical(args),data]),set()).add(cards[k][1])
        checked['first_answer'] += 1
    t.check(seen==cards.keys())
    checked['more_than_one_spelling'] = sum(len(items)>1 for items in normalized.values())
    checked['tie_groups_in_audit'] = db.execute("""select count(*) from (
        select account,task_id,real_ts from read_parquet(?) group by all having count(*)>1)""",
        [list(t.local(root,name,'audit'))]).fetchone()[0]
    return checked


if __name__=='__main__':
    seal = json.loads(t.SEAL.read_bytes())
    t.check(seal['pins']==t.pins())
    with t.duckdb.connect(config={'threads':2,'temp_directory':''}) as db:
        db.execute("SET enable_progress_bar=false")
        for model in t.NAMES[1:]:
            print(model,check_one(db,Path(sys.argv[1]),model,seal['forecasts'][model]),flush=True)
