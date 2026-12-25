"""Pre-booking and observed changes. Replay only the frozen local exercise."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sqlite3
import sys

from score128 import classify, check_cell, distribution, require, HERE, DUE_NS
from collect128b import Insert, Invocation, Ticket, Booking, corroborate
import verify128b

PINS = ['f818b42c4bad3927bb9c1321fdc7189def3956c1255513c1ec09040915838f3a',
        'eeeea2ebca11fd32d7c0029d14d96a78f20474d8b87898909cfd72ff99a7088d']
METHODS = ('base','bad_base','book','bad_list','bad_book','both_bad','no_book',
           'change','change_both_bad')


def replay(row):
    key = Invocation(*row['key'])
    ticket = Ticket(key,tuple(map(tuple,row['docs'])))
    start,event,received,decided,_ = row['t']
    insert = Insert(key,row['receiver'],tuple(row['columns']),row['kind'],start,event)
    receipt = Booking(key,row['reservations'][0],row['booked'],row['arrived'])
    for j,changed in ((2,None),(7,row['changed'])):
        result = corroborate(ticket,insert,received,receipt,exercise=True,
                             changed=changed,complete_values=True)
        require(decided-start < DUE_NS and tuple(row['views'][j])==result,'new replay')


def load():
    folder = HERE/'receiver128b'
    source = verify128b.audit(folder)
    require(source['sha256_lf']==PINS,'trial files')
    rows = []
    with (folder/'handoff128b.jsonl').open('rb') as obs, (folder/'truth128b.jsonl').open('rb') as ref:
        for line,hidden in zip(obs,ref,strict=True):
            batch = json.loads(line)
            for row in batch:
                replay(row)
            for i,(row,fact) in enumerate(zip(batch,json.loads(hidden),strict=True)):
                fact['q'] = 0 if fact['receiver']==fact['owner'] else fact['handler']
                fact['previous'] = None if not i%2 else rows[-1][1]['q']
                rows.append((row,fact))
    return source,rows


def compare(rows,pad):
    cells = {k:defaultdict(Counter) for k in METHODS}
    transitions = {k:defaultdict(Counter) for k in METHODS}
    errors = defaultdict(set)
    totals,summary = defaultdict(Counter),defaultdict(Counter)
    paired = Counter()
    groups = defaultdict(Counter)
    for row,fact in rows:
        q,prev = fact['q'],fact['previous']
        delivered = row['t'][-1]+pad
        timely = delivered < min(fact['start']+DUE_NS,fact['end'])
        name = f"{fact['n']}_{fact['cache']}"
        g = name+'_'+str(q)
        scores = {}
        for k,view in zip(METHODS,row['views'],strict=True):
            result = scores[k] = classify(view,q,timely)
            cells[k][g][result] += 1
            totals[k][result] += 1
            if prev is not None and prev != q:
                transitions[k][f'{prev}_{q}'][result] += 1
                summary[k]['changes'] += 1
                summary[k]['timely_after_change'] += result=='timely'
            if q not in view:
                errors[k].add(row['key'][0])
                summary[k].update(early_exclusion=timely,wrong_single=len(view)==1,
                                  early_wrong_single=timely and len(view)==1)
        groups[name][scores['change']] += 1
        old,new = scores['base']=='timely',scores['change']=='timely'
        paired['both' if old and new else 'gain' if new else 'loss' if old else 'neither'] += 1
    for k in METHODS:
        summary[k]['sessions_with_exclusion'] = len(errors[k])
        summary[k]['passed'] = sum(map(check_cell,cells[k].values()))
        require(len(cells[k])==24 and totals[k].total()==12800 and summary[k]['changes']==4480,
                'coverage')
        require(all(c.total()==(1600 if g.endswith('_0') else 320) for g,c in cells[k].items()),
                'groups')
    require(cells['book']==cells['base'] and cells['bad_base']==cells['both_bad'],'booking')
    return dict(pad_ns=pad,totals=totals,methods=summary,change_by_group=groups,
                change_vs_base=paired,cells=cells,transitions=transitions)


def diagnostics(rows):
    groups = defaultdict(lambda:defaultdict(list))
    buckets = defaultdict(Counter)
    clocks = defaultdict(Counter)
    for r,f in rows:
        a,b,c,d,e = r['t']
        key = (tuple(map(tuple,r['docs'])),r['receiver'],tuple(r['columns']),r['kind'],r['changed'])
        buckets[key][f['q']] += 1
        for g in ('all',f"{f['n']}_{f['cache']}"):
            clocks[g].update(total=1,observed=b<f['end'],received=c<f['end'],
                             issued=d<f['end'],delivered=e<f['end'],in_budget=e<a+DUE_NS)
            for name,value in [('booking',r['arrived']-r['booked']),('work',f['end']-a),
                               ('compute',d-c),('elapsed',e-a),('margin',f['end']-e)]:
                groups[g][name].append(value)
    return dict(clocks={g:{name:distribution(seq) for name,seq in info.items()}
                        for g,info in groups.items()},before_end=clocks,
                limit=dict(groups=len(buckets),maximum=sum(max(v.values()) for v in buckets.values()),
                           ambiguous=sum(v.total() for v in buckets.values() if len(v)>1)))


def sensitivity():
    """Changed bits with a missing value; equal bits with two catalogue matches."""
    key = Invocation('exercise','parallel',1,'one')
    ticket = Ticket(key,((0,1),(1,2)))
    book = Booking(key,1,1,2)
    result = []
    db = sqlite3.connect(':memory:')
    try:
        db.executescript('''CREATE TABLE source(k,body);
          INSERT INTO source VALUES ('K0000',1),('K0001',NULL);
          CREATE TABLE catalogue(k PRIMARY KEY);
          INSERT INTO catalogue VALUES ('K0000'),('K0001');''')
        for q,sql in ((2,'SELECT body IS NOT NULL FROM source ORDER BY rowid'),
                      (3,'SELECT k IN (SELECT k FROM catalogue) FROM source ORDER BY rowid')):
            values = [x for x, in db.execute(sql)]
            changed = values[0]!=values[1]
            event = Insert(key,2,('k','body'),'bit',3,4)
            safe,bad = (corroborate(ticket,event,5,book,exercise=True,
                        changed=changed,complete_values=ok) for ok in (False,True))
            require(safe==(2,3) and q in safe,'unverified fill')
            result.append(dict(truth=q,values=values,checked=list(safe),assumed=list(bad)))
    finally:
        db.close()
    return result


def calculate():
    source,data = load()
    return dict(source=source, **diagnostics(data), actual=compare(data,0),
                delay5=compare(data,5_000_000),sensitivity=sensitivity())


if __name__=='__main__':
    dest = HERE/'receiver128b_result.json'
    result = calculate()
    if sys.argv[1:]==['--write']:
        with dest.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,sort_keys=True,indent=1)
            f.write('\n')
    else:
        require(not sys.argv[1:] and result==json.loads(dest.read_bytes()),'reproduction')
    print(result['actual']['totals']['change'], result['actual']['methods']['change'])
