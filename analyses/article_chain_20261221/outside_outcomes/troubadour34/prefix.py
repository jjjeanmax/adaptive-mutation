"""What did the designated reviewer record strictly before the retrospective cut?"""
from collections import Counter
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re

HERE = Path(__file__).parent
PILOT = {198,236,249,318}
LEADS = (0,60,900)


def require(cond, msg):
    if not cond:
        raise ValueError(msg)


def stamp(s):
    require(type(s) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',s),'clock')
    return int(datetime.fromisoformat(s.replace('Z','+00:00')).timestamp())


def observe(created, events, cut):
    require(type(cut) is int,'cut')
    if stamp(created)>=cut:
        return 'not_open',False,False
    valid = []
    for r in events:
        t = stamp(r['time'])
        if t>=cut:
            continue
        require(set(r)=={'time','state'} and t>=stamp(created),'unbound review')
        valid.append((t,r['state']))
    if not valid:
        return 'no_review',False,False
    when = max(t for t,s in valid)
    states = {s for t,s in valid if t==when}
    state = next(iter(states)) if len(states)==1 else 'ambiguous'
    if state not in ('APPROVED','COMMENTED','CHANGES_REQUESTED'):
        state = 'ambiguous'
    return state,any(s=='APPROVED' for _,s in valid),True


def load():
    rows = [json.loads(x) for x in (HERE/'before.jsonl').read_bytes().splitlines()]
    require(len(rows)==len({r['pr'] for r in rows})==75,'fixed denominator')
    require([r['pr'] for r in rows]==sorted(r['pr'] for r in rows),'order')
    for r in rows:
        require(set(r)=={'pr','created','merged','reviews'} and type(r['pr']) is int
                and r['merged'].startswith('2026-12-15T') and stamp(r['created'])<=stamp(r['merged']),
                'cohort')
    return rows


def predict(rows):
    return [[r['pr'],lead,*observe(r['created'],r['reviews'],stamp(r['merged'])-lead)]
            for r in rows for lead in LEADS]


def digest(table):
    return hashlib.sha256(json.dumps(table,separators=(',',':')).encode()).hexdigest()


if __name__=='__main__':
    data = load()
    table = predict(data)
    print(digest(table))
    for k in LEADS:
        print(k,Counter(v for n,t,v,a,b in table if t==k),
              sum(a for n,t,v,a,b in table if t==k),sum(b for n,t,v,a,b in table if t==k))
