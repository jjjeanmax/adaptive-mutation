"""Offline reconciliation of all five arms, including the pre-allocation database."""
from contextlib import closing
import json
import sqlite3
from types import SimpleNamespace

import audit_reservation as prior
from contrast26 import audit as previous
from contrast26.run import isolated
from ledger48 import layout, observer, run, score
from reservation.sink import check
from sender.source_history import before_zone_digests

OBS = run.BASE/'observed'
digest = run.old.digest


def open_db(path):
    return closing(sqlite3.connect(path.resolve().as_uri()+'?mode=ro', uri=True))


def inventory(before, after, groups):
    for table in ('positions','movements'):
        sql = 'SELECT * FROM '+table+' ORDER BY rowid'
        check(before.execute(sql).fetchall()==after.execute(sql).fetchall())
    check(before.execute('PRAGMA integrity_check').fetchall()==[('ok',)])
    check(before.execute('SELECT COUNT(*) FROM reservations').fetchone()==(0,))
    check(before.execute('SELECT COUNT(*) FROM receipts').fetchone()==(0,))
    check(before.execute('SELECT COUNT(*) FROM movements').fetchone()==(6*layout.N,))
    check(before.execute('SELECT COUNT(*) FROM positions').fetchone()==(2*layout.N,))
    used, refs, by_box = set(),set(),{}
    for group in groups:
        check(len(group['pairs'])==2*len(layout.ARMS))
        pattern = None
        for need, spare in group['pairs']:
            check(need != spare and not used.intersection((need,spare)))
            used.update((need,spare))
            ref, = before.execute('SELECT ref FROM positions WHERE box=?',(need,)).fetchone()
            check(ref not in refs)
            refs.add(ref)
            rows = before.execute(
                'SELECT box,threshold,ordinal,delta,balance,visible FROM positions '
                'JOIN movements USING(box) WHERE ref=? ORDER BY box,ordinal',(ref,)).fetchall()
            check(len(rows)==6 and {r[0] for r in rows}=={need,spare})
            values = []
            for key in (need,spare):
                events = [r for r in rows if r[0]==key]
                check([r[2] for r in events]==[0,1,2])
                balance = sum(r[3] for r in events)
                check(all(balance==r[4] and (balance<r[1])==(key==need)
                          and r[5]==int(group['link']!='missing') for r in events))
                values.append([r[1:4] for r in events])
                by_box[key] = [list(r[:4]) for r in rows] if events[0][5] else None
            if pattern is None:
                pattern = values
            check(pattern==values)
    check(len(used)==2*layout.N and len(refs)==layout.N)
    return by_box


def load(folder, pin, index):
    raw = (folder/'index.json').read_bytes()
    check(digest(raw)==index)
    files = json.loads(raw)
    counts = dict(calls=14*layout.N, issued=2*layout.N, truth=layout.N+1,
                  source=layout.N+1, service=7*layout.N, recorder=6*layout.N+1)
    check(set(files)=={k+'.jsonl' for k in counts} | {'initial.sqlite','recipient.sqlite',
                      'allocation.json','frozen.json','public.json'})
    data = {}
    for name,expected in files.items():
        raw = (folder/name).read_bytes()
        check(digest(raw)==expected)
        key = name.split('.')[0]
        if name.endswith('.jsonl'):
            data[key]=list(map(json.loads,raw.splitlines()))
            check(len(data[key])==counts[key])
        elif name.endswith('.json'):
            data[key]=json.loads(raw)
    public = data['public']
    check(public['plan']==run.PLAN and public['code']==before_zone_digests(run.pins()))
    check(public['pin']==files['truth.jsonl']==pin and data['source'][0]==dict(plan=pin))
    check(public['inventory']==data['recorder'].pop(0)==dict(
        stock=files['allocation.json'], snapshot=files['initial.sqlite']))
    check(data['frozen']['pins']=={k:files[k] for k in ('calls.jsonl','issued.jsonl')})
    check(data['truth'][1:]==list(layout.schedule(data['truth'][0]['seed'],data['allocation'])))
    return data


def reconcile(data, before, after):
    by_box = inventory(before, after, data['allocation'])
    # Check every extended message before adapting to the historical validator.
    ledger = {}
    calls, recorder = list(data['calls']), list(data['recorder'])
    for i, ref in enumerate(data['truth'][1:]):
        row = calls[14*i+2]
        msg = row['reply']
        check(msg==recorder[6*i] and msg['kind']=='reserve')
        answer = dict(msg['answer'])
        box = ref['job']['target']
        check(box==answer['box'] and box not in ledger and answer.pop('ledger')==by_box[box])
        ledger[box] = by_box[box]
        recorder[6*i] = dict(msg,answer=answer)
        calls[14*i+2] = dict(row,reply=recorder[6*i])

    def view(order, first, receipt):
        msg = receipt['reply']
        ans = msg['answer']
        amended = dict(msg, answer=dict(ans,ledger=ledger[ans['box']]))
        return observer.view(order, first, dict(receipt,reply=amended))

    check(set(ledger) <= set(by_box) and len(ledger)==layout.N)
    adapter = SimpleNamespace(MS=previous.MS, view=view, estimate=observer.estimate, action=observer.action)
    replay = isolated(prior.reconcile, N=layout.N, m=adapter)
    verify = isolated(previous.reconcile, replay=replay, layout=layout)
    rows = verify(dict(data, recorder=recorder, calls=calls), after)
    for row, ref in zip(rows,data['truth'][1:],strict=True):
        row['link']=ref['link']
        check(row['box_expected']==(not row['extra'] or row['case']=='shadow'))
    return rows


def report(folder, pin, index):
    data = load(folder, pin, index)
    with open_db(folder/'initial.sqlite') as before, open_db(folder/'recipient.sqlite') as after:
        rows = reconcile(data,before,after)
    return dict(score.score(rows), pin=pin, index=index,
                calls=len(data['calls']), sqlite_rows=4*layout.N)


if __name__=='__main__':
    expected = json.loads((run.BASE/'result.json').read_bytes())
    actual = report(OBS,expected['pin'],expected['index'])
    check(actual==expected)
    print('Verified', actual['episodes'], 'episodes,', actual['calls'], 'exchanges,',
          actual['sqlite_rows'], 'recipient rows')
