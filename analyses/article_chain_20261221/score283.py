"""Blinded replay of locked predictions and post-hoc diagnostics, no re-timing."""
from base64 import b64decode
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import capture283 as c
from capture283 import (Assignment, Call, ConsumerEstimate, Evidence, Link, Owner, Reserve,
                        Result, Scope, Seen, Snapshot, Waiting, a, check, f, identify)
from phase_consumer_revision import BOTH, combine
from phase_request_two_lines import GAP

OBS = 'f6d7d5479af31e1967833ad13b971264407cbe22464df69799393704456f9fbd'
APPLIED = '8d14ecbe7247569dc94ebe1e8bf17cb2a7221e06c151bc42e0f78dfb4b4a2994'
DEST = c.HERE/'scores283.json'


def load(path,pin):
    check(a.c.digest(path)==pin)
    return json.loads(zlib.decompress(b64decode(path.read_bytes().strip(),validate=True)))


def unpack(entry):
    o,a,w = entry
    snapshot = w[3]
    return Evidence(Owner(*o[:-1],tuple(Reserve(*r) for r in o[-1])),
                    Assignment(Scope(*a[0]),Call(*a[1]),*a[2:]),
                    Waiting(Scope(*w[0]),Call(*w[1]),w[2],
                            Snapshot(Link(*snapshot[0]),*snapshot[1:])))


def fault_tests(row,result,peer):
    e,q,s,at = unpack(row['event']),Call(*row['read']),Scope(*row['scope']),row['at']
    other = unpack(peer['event'])
    o,a,w = e
    opposite = other.waiting.slot
    check(opposite!=w.slot and o.rows==other.owner.rows)
    invalid = {'lost':(), 'duplicate':(e,e),
               'partial':(e._replace(owner=o._replace(complete=False)),),
               'one_row':(e._replace(owner=o._replace(rows=o.rows[:1])),),
               'late':(e._replace(owner=o._replace(received=at+1)),),
               'wrong_slot':(e._replace(waiting=w._replace(slot=opposite)),),
               'wrong_owner_ref':(e._replace(assignment=a._replace(receipt=other.assignment.receipt)),),
               'wrong_wait':(e._replace(waiting=w._replace(observed=other.waiting.observed)),),
               'wrong_call':(e._replace(waiting=w._replace(call=other.waiting.call)),)}
    for field in s._fields:
        value = getattr(s,field)
        replacement = value+1 if type(value) is int else value+'-other'
        invalid[field] = (e._replace(assignment=a._replace(
            scope=s._replace(**{field:replacement}))),)
    for k,batch in invalid.items():
        check(identify(s,q,at,batch)==BOTH)
    check(identify(s,q,at+GAP,(e,))==BOTH)
    # A fully consistent but false mapping to a valid neighbour.
    fake = Evidence(o,a._replace(receipt=other.assignment.receipt),w._replace(slot=opposite))
    wrong = identify(s,q,at,(fake,))
    # Swap names consistently and also reverse the two rows.
    renamed = tuple(Reserve('s'+r.slot,'r'+r.receipt,r.occupied) for r in reversed(o.rows))
    swapped = Evidence(o._replace(rows=renamed),a._replace(receipt='r'+a.receipt),
                       w._replace(slot='s'+w.slot))
    check(identify(s,q,at,(swapped,))==result)
    return sorted([*invalid,'expired']),wrong


def replay(rows,setup):
    model = ConsumerEstimate(*setup)
    answers = []
    check(len(rows)==2)
    for k,row in enumerate(rows):
        at,q = row['at'],Call(*row['read'])
        scope = Scope(*row['scope'])
        e = unpack(row['event'])
        tick,token,close = row['opening']
        check(tick<close<=row['prepare']<=row['start']<=at<=row['delivered']<=row['closed'])
        check(row['start']<=row['begin']<row['end']<=row['closed'] and min(row['controls'])>0)
        check(e.waiting.observed.received<=row['start'] and e.owner.received<=row['start'])
        model.estimate(tick,Call(token,f'line{k}','POST',q.service,c.OPEN))
        model.close(Result(token,q.before,200,False),True,access_source=True,closed=close)
        out = model.observe(at,q,(Seen(token,q.before,close),),scope=scope,
                            evidence=(e,),require_revision=True)
        check(not model.broken and [list(out.original),out.use,out.phases]==row['forecast'])
        check(combine(out.original,out.use).phases==out.original.possible)
        model.close(Result(q.token,q.before,200,False),closed=row['closed'])
        check(not model.broken)
        faults,wrong = fault_tests(row,out.use,rows[1-k])
        old = identify(scope,q,at,(unpack(row['old']),))
        refresh,event,cut,later,delivered = row['refresh']
        check(row['closed']<cut<=delivered)
        check(identify(Scope(*refresh),q,cut,(unpack(event),))==later)
        check(identify(scope,q,at,(e._replace(waiting=None),))==BOTH)
        check(identify(scope,q,at,(e._replace(owner=None),))==BOTH)
        answers.append((out,old,later,wrong,faults))
    return answers


def actual(rows,truth):
    block,n,g,(release,resumed,(journal,attribution,balances,lists)) = truth
    total = n*(n+1)//2
    check(len(journal)==len(attribution)==2 and len(balances)==len(lists)==1)
    uses = {balances[0][0]:1,lists[0][0]:2}
    check(len(uses)==2 and balances[0][1]==lists[0][1]==total)
    check({r[0] for r in journal}=={r[0] for r in attribution} and journal[0][0]!=journal[1][0])
    check({r[1] for r in attribution}==set(uses))
    check(all(old==1 and new==2 and value==total for _,_,_,value,old,new in journal))
    check(max(row['refresh'][-1] for row in rows) <= release)
    for row,(begin,end) in zip(rows,resumed,strict=True):
        check(release<=begin<end)
        refresh,event,_,_,_ = row['refresh']
        e = unpack(event)
        slot,q,gen = next(r for r in attribution if r[1]==row['read'][0])
        entry = next(r for r in journal if r[0]==slot)
        check(slot==e.waiting.slot and entry[1]==gen==Scope(*refresh).generation)
        check(entry[2]==(0 if g==4 or uses[q]==1 else None))
        check((e.waiting.slot!=unpack(row['event']).waiting.slot)==(g==3))
        check((unpack(row['old']).waiting.slot!=unpack(row['event']).waiting.slot)==(g==2))
    return [uses[r['read'][0]] for r in rows]


def score():
    data = load(c.DEST,OBS)
    check(data['pins']==c.pins())
    setup = f.model()
    observations = data['observations']
    predicted = [replay(pair,setup) for pair in observations]
    outcomes = load(c.OUTCOMES,APPLIED)
    check(outcomes['observations']==OBS and len(observations)==256)
    totals,controls = defaultdict(Counter),Counter()
    for rows,forecasts,ledger,design in zip(observations,predicted,outcomes['ledger'],
                                            c.schedule(),strict=True):
        check(tuple(ledger[:3])==design)
        block,n,g = design
        uses = actual(rows,ledger)
        keys = ('all',f'g{g}',f'n{n}',f'g{g}/{n}')
        wins = []
        check(rows[0]['closed'] < rows[1]['start'])
        for row,(out,old,later,wrong,faults),truth in zip(rows,forecasts,uses,strict=True):
            controls.update(faults)
            cost = row['delivered']-row['start']
            prep = row['start']-row['prepare']
            timely = cost<=GAP and row['delivered']<row['end'] and cost<min(row['controls'])
            event,fresh = unpack(row['event']),unpack(row['refresh'][1])
            ok = int(out.use==truth)
            wins.append((ok,int(timely),ok*timely))
            for key in (*keys,f'g{g}/{n}/{truth}'):
                v = totals[key]
                v.update(dict(n=1,correct=ok,excluded=int(not out.use&truth),
                              unknown=int(out.use==BOTH),old_unknown=int(old==BOTH),
                              refreshed=int(later==truth),refresh_unknown=int(later==BOTH),
                              wrong_excluded=int(not wrong&truth),
                              receipt_250ms=int(cost<=GAP),strict=int(timely),on_time=ok*timely,
                              before=int(row['delivered']<row['begin']),
                              observations_before=int(row['start']<=row['begin']),
                              before_end=int(row['delivered']<row['end']),
                              old_comparison=int(event.waiting.observed.compared<event.assignment.issued),
                              old_refresh=int(fresh.waiting.observed.compared<fresh.assignment.issued),
                              q0=int(out.original.possible==1),retained_q0=int(out.phases==1)))
                for label,value in [('cost',cost),('prepare',prep)]:
                    v[label+'_min'] = min(v.get(label+'_min',value),value)
                    v[label+'_max'] = max(v.get(label+'_max',value),value)
        for key in keys:
            v = totals[key]
            v['pairs']+=1
            v['distinct']+=forecasts[0][0].use!=forecasts[1][0].use
            for index,label in enumerate(('right','strict','timely_correct')):
                v['pairs_'+label]+=min(o[index] for o in wins)
    return dict(pins={c.DEST.name:OBS,c.OUTCOMES.name:APPLIED,Path(__file__).name:a.c.digest(Path(__file__))},
                counts=dict(totals),faults_unknown=dict(controls),phase_accuracy=None,corporate=None)


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(c.verify_or_write(DEST,score(),len(sys.argv)==2))
