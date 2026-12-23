"""Audit observed authority, delivery and use without changing a recorded decision."""
import json
from pathlib import Path
import sys

import launch51
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'closed_loop'))
try:
    from sender.source_history import at_78d75fd
finally:
    sys.path.pop(0)
import logical
import driver51 as live
import second
from second import require, database, mechanism
from common45 import digest
from direct_check import project
from workflow_phase_review.task_effect import stamp, LIMIT

HERE = Path(__file__).resolve().parent
TABLES = {
    'internal':'4aa021d7310065cec00391f594f0199bbb83ec15f82df3bcd3e3532afb0a87a7',
    'mtd':'bec236631798efaa7ed6f846e97b717535d4e7711f42cdf6a79cc2830df69582',
}
PINS = {"internal":"bf70ad5755223ea3ce7eac8f8a8ea2d161587b5e254862797e51a31a2e86aef6","mtd":"27b02b196b24c777b6547c793790ff8f6802678afbb667e3b69117f00665e77e"}


def archive(root):
    index = (root/'index.json').read_bytes()
    require(digest(index) == PINS[root.name], 'frozen archive')
    hashes = json.loads(index)
    require(set(hashes) == set(launch51.OUTPUT) | {'code.json','prepared.json'}, 'sources')
    derived = (root/'logical.json').read_bytes()
    require(digest(derived) == TABLES[root.name], 'export pin')
    logical_pins = json.loads(derived)
    require(logical_pins.keys()==logical.SCHEMA.keys(), 'table list')
    for name,pin in hashes.items():
        if name in logical_pins:
            require(digest((root/(name+'.jsonl')).read_bytes()) == logical_pins[name], 'table '+name)
        else:
            require(digest((root/name).read_bytes()) == pin, 'modified '+name)
    require(json.loads((root/'code.json').read_bytes()) ==
            {k:digest(v) for k,v in at_78d75fd(launch51.pins()).items()}, 'observer version')
    require(json.loads((root/'prepared.json').read_bytes()) ==
            {'mode':'full', 'grid':hashes['grid.json']}, 'committed grid')
    grid = json.loads((root/'grid.json').read_bytes())
    require(len(grid) == 1280 and sorted(grid) == sorted(live.grid()), 'full schedule')
    return grid


def stock(root):
    # The closed journal is used solely for retrospective validation.
    with database(root/'use.sqlite') as db:
        seq = [(tuple(json.loads(key)),p) for key,p in
               db.execute('SELECT scope,part FROM supply ORDER BY rowid')]
        entries = {(tx,p):(k,r,path,item) for tx,p,k,r,path,item in
                   db.execute('SELECT tx,part,scope,ref,path,payload FROM supply WHERE visible=1')}
        balances = {(tx,p,a):(lo,hi) for tx,p,a,lo,hi in db.execute('SELECT * FROM postings')}
    with database(root/'observed.sqlite') as db:
        require(entries == {(tx,p):(k,r,path,item) for tx,p,k,r,path,item in
                            db.execute('SELECT * FROM observed')}, 'exposed calls')
        require({(tx,p,a):(lo,hi) for tx,p,a,lo,hi in db.execute('SELECT * FROM balances')}
                == {k:v for k,v in balances.items() if k[:2] in entries}, 'exposed balances')
    with database(root/'orders.sqlite') as db:
        require([(key[3],p) for key,p in seq] == list(db.execute(
            'SELECT tx,part FROM mandate ORDER BY rowid')), 'mandate order')
        revoked = {(tx,p):at for tx,p,at in db.execute('SELECT * FROM withdrawal')}
    with database(root/'current.sqlite') as db:
        final = {tx:(json.loads(doc),flag) for tx,doc,flag in db.execute('SELECT * FROM current')}
    return seq,entries,balances,revoked,final


def delivery(doc, evidence, when, earliest, withdrawal):
    if doc is None:
        require(evidence is None, 'expected silence')
        return
    require(type(evidence) is dict and set(evidence) == {'doc','at','revoked'}
            and stamp(evidence['doc']) == stamp(doc) and earliest <= evidence['at'] < when
            and evidence['revoked'] is (withdrawal is not None and withdrawal < evidence['at']),
            'order at read')


def replay(data, result, rcpt, context, partner, publication, posted, removed, case):
    doc, work, probe, label = context
    key, p = doc['key'], doc['part']
    review, effect, reply = result['review'], result['effect'], result['reply']
    tick = reply['answer']['tick']
    start, seen, received = data['begin'], data['seen'], rcpt['received']
    require(stamp(result) == rcpt['answer_digest'] and data['arrived'] == rcpt['returned']
            and data['key'] == rcpt['key'] == key and data['part'] == rcpt['part'] == p
            and stamp(data['work']) == stamp(work), 'delivery')
    times = (start,doc['at'],seen,probe,rcpt['query'],rcpt['returned'],tick,
             result['issued'],received,rcpt['use'])
    require(times == tuple(sorted(times)) and rcpt['returned'] < tick, 'decision order')
    if removed is not None:
        require((case == 'withdraw' and probe < removed < rcpt['query']) or
                (case == 'withdraw_late' and received < removed < rcpt['use']), 'withdraw chronology')
    delivery(publication,review,tick,effect['at'] if effect else data['arrived'],removed)
    delivery(publication,rcpt['last'],rcpt['use'],received,removed)
    altered = doc.copy()
    if case in ('false_order','shared_error'):
        altered['allowed'], = set(doc['accounts']) - {doc['allowed']}
    require(stamp(altered) == stamp(data['assignment']), 'relayed copy')
    for name in ('pointer','reread','effect'):
        event = effect if name == 'effect' else data[name]
        missing = (case == 'no_effect' if name == 'effect' else
                   case == 'silent' or name == 'pointer' and case == 'lost_pointer')
        if missing:
            require(event is None, 'missing observation')
            continue
        foreign = name != 'effect' and (case == 'wrong_read' or
                                         case == 'wrong_pointer' and name == 'pointer')
        order, product, first, _ = partner if foreign else context
        if name == 'effect':
            low,high = data['arrived'],tick-1
        elif name == 'pointer' or foreign:
            low,high = first,rcpt['query']
        else:
            low,high = rcpt['query'],data['arrived']
        expected = dict(key=order['key'],part=p,receipt=order['receipt'],path=order['path'],
                        payload=stamp(product),effects=posted[order['key'][3],p],at=event['at'])
        require(low <= event['at'] <= high and stamp(expected) == stamp(event), 'receiver read')
    require(stamp(live.predict(data,review,effect,tick)) == stamp(reply), 'answer replay')
    require('q0' in reply['public']['phases'] and len(reply['public']['phases']) > 1
            and all(a['automatic_defender_action_authorized'] is False
                    for a in (reply['public'],reply['answer'])), 'passive mode')
    accepted = live.still_current(data,review,effect,reply['answer'],received,rcpt['last'],rcpt['use'])
    require(accepted is rcpt['accepted'], 'consumer check')
    return dict(truth=label, elapsed=received-start, use=rcpt['use']-start, accepted=accepted,
                answers=dict(before=reply['before'],owner=reply['owner'],verified=reply['answer']['phases']),
                direct=reply['direct'], removed=removed is not None)


def observations(root):
    grid = archive(root)
    with logical.local(root) as restored:
        refs = second.references(restored)
        seq, visible, balances, withdrawn, final = stock(restored)
    log = second.read_log(root/'events.jsonl','obs')
    receipts = second.read_log(root/'received.jsonl')
    require(len(refs) == 5120 and refs.keys() == log.keys() == receipts.keys(), 'coverage')
    order = list(log)
    require(order == list(receipts), 'order at receipt')
    rows = {}
    for (tx,p,account),(lo,hi) in sorted(balances.items()):
        rows.setdefault((tx,p),[]).append([account,hi-lo])
    slots = [k[5] for k,p in seq[:2]]
    boot = seq[0][0][1]
    require(len(set(slots))==2, 'slots')
    previous, seen_sessions = 0,set()
    for i,(kind,case,bits) in enumerate(grid):
        keys = [key for key,p in seq[4*i:4*i+2]]
        session = keys[0][0]
        require(session not in seen_sessions and keys[0][2] != keys[1][2], 'session')
        seen_sessions.add(session)
        begin = log[keys[0],1]['obs']['begin']
        base, initial, _, _ = refs[keys[0],1]
        accounts = base['accounts']
        require(previous <= begin, 'overlapping grid sessions')
        for p in (1,2):
            pos = 4*i + 2*(p-1)
            block = order[pos:pos+2]
            require(seq[pos:pos+2] == [(k,p) for k in keys] and set(block)==set(seq[pos:pos+2]),
                    'parallel work')
            seen = log[keys[0],p]['obs']['seen']
            require(previous <= refs[keys[0],p][0]['at'] <= refs[keys[1],p][0]['at'] <= seen
                    <= refs[keys[0],p][2] <= refs[keys[1],p][2] <= receipts[block[0]]['query'],
                    'paired chronology')
            for k,part in block:
                n = keys.index(k)
                doc,work,probe,label = refs[k,p]
                tx = k[3]
                require(part == p and k == (session,boot,k[2],tx,1,slots[n],i+1)
                        and doc['accounts']==accounts and doc['path']==base['path']
                        and work['page']==initial['page'] and mechanism(tx,work)=='q'+str(kind),
                        'grid identity')
                require(doc['allowed'] == accounts[accounts.index(refs[k,1][0]['allowed'])
                                                   ^ int(p==2 and case=='approved')], 'amendment')
                changed = {a for a,qty in rows[tx,p] if qty}
                dest = live.destination(case,p,accounts.index(doc['allowed']),bits[2*(p-1)+n])
                require(changed == {accounts[d] for d in dest}, 'balance vs grid')
                require(((tx,p) in visible) == (case!='no_effect'), 'receiver availability')
                removed = withdrawn.pop((tx,p),None)
                require((removed is not None)==(p==2 and case in ('withdraw','withdraw_late')),
                        'withdrawal schedule')
                publication = doc.copy()
                if case == 'stale':
                    publication = refs[k,1][0]
                elif case == 'shared_error':
                    publication['allowed'], = set(accounts) - {doc['allowed']}
                elif case == 'no_order':
                    publication = None
                if p == 2:
                    expected = None if publication is None else (publication,int(removed is not None))
                    require(final.pop(tx,None) == expected, 'last assignment')
                data = log[k,p]['obs']
                receipt = receipts[k,p]
                require(data['begin']==begin and data['seen']==seen and previous <= receipt['query'],
                        'paired start and use')
                previous = receipt['use']
                record = replay(data,log[k,p]['result'],receipt,refs[k,p],refs[keys[1-n],p],
                                publication,rows,removed,case)
                yield case,k,p,record
    require(not withdrawn and not final,'unpaired audit facts')


def score(book,key,truth,answer,on):
    c = book.setdefault(key,dict(n=0,correct=0,excluded=0,ambiguous=0,late=0))
    c['n'] += 1
    c['correct'] += on and answer == [truth]
    c['late'] += not on
    c['excluded'] += truth not in answer
    c['ambiguous'] += len(answer)>1 and truth in answer


def timing(times):
    ordered = sorted(times)
    return dict(n=len(times), p50=ordered[(len(times)-1)//2], p95=ordered[(len(times)*95+99)//100-1],
                maximum=ordered[-1],late=sum(t>=LIMIT for t in times))


def summary(root):
    roles, methods, conditions, shifts, first = {}, {}, {}, {}, {}
    same, unlabelled = 0,0
    elapsed = {'1':[], '2':[]}
    use, excluded, routine = [],set(),set()
    for case,k,p,r in observations(root):
        on = r['elapsed'] < LIMIT
        elapsed[str(p)].append(r['elapsed'])
        use.append(r['use'])
        truth, answers = r['truth'],r['answers']
        current = answers['verified']
        same += project(current) == r['direct']
        if p == 1:
            first[k] = (truth,current,on)
        else:
            old, earlier, early = first.pop(k)
            group = 'unknown' if old=='unknown' else 'fixed' if old==truth else 'changed'
            c = shifts.setdefault(group,dict(n=0,carry=0,repeat=0,both=0))
            c['n'] += 1
            c['carry'] += early and earlier == [truth]
            c['repeat'] += on and current == [truth]
            c['both'] += early and on and earlier == [old] and current == [truth]
        if truth == 'unknown':
            require(case=='zero' and p==1 and len(current)>1, 'unlabelled')
            unlabelled += 1
            continue
        if truth == 'q0':
            routine.add(k[0])
            if truth not in current:
                excluded.add(k[0])
        score(roles,truth,truth,current,on)
        for method,answer in answers.items():
            score(methods,method,truth,answer,on)
            score(conditions.setdefault(case,{}),method,truth,answer,on)
    require(not first and len(roles)==6, 'role coverage')
    passed = {k: 5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n'] for k,c in roles.items()}
    return dict(roles=roles,methods=methods,conditions=conditions,pass_by_role=passed,
                timing_ns={p:timing(t) for p,t in elapsed.items()}, use_ns=timing(use),
                shifts=shifts, unlabelled=unlabelled, direct_agreement=same,
                sessions_with_routine=len(routine), sessions_excluding_routine=len(excluded))


def main():
    report = {}
    for name in PINS:
        root = HERE/name
        row = summary(root)
        import independent
        other = independent.report(root)
        require(row['roles']==other['roles'] and row['unlabelled']==other['unlabelled'],
                'independent recount')
        row['withdrawals'] = other['withdrawals']
        print(name,row['methods'],row['shifts'],row['direct_agreement'])
        report[name] = row
    path = HERE/'result.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(report,f,sort_keys=True,indent=2)
            f.write('\n')
    else:
        require(not sys.argv[1:] and report==json.loads(path.read_bytes()),'changed report')


if __name__ == '__main__':
    main()
