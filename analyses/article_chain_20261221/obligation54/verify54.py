"""Audit the archived debt statements and consumer decisions. No VM access."""
from collections import Counter
import json
from pathlib import Path
import sys

import launch54
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'closed_loop'))
try:
    from sender.source_history import at_78d75fd
finally:
    sys.path.pop(0)
import driver54 as live
import second54
from verify53 import (logical, second, require, stamp, LIMIT, digest, stock, timing, delivery,
                      mechanism, channels, verify_channels, authority_journal, issued)
from workflow_phase_review.task_obligation import decide, usable

HERE = launch54.HERE
PINS = {'internal':'53fd674c63b464fd50e1a257d429f9f27fec3cad0b465bdd05cbdcb7bf7db114',
        'mtd':'d9bd0d460a46e56f06c5030505dac17a06a72f7a14e7c2b5e9ff599fc5ebc584'}
TABLES = {'internal':'48b5507c60be78e29c142354c036051b78f30e6bef2e130f299bb3e420ca25a3',
          'mtd':'ec49248dffed328973151f0e5721724f06f7f3649ec6d4f0afa78a33bf6cebd1'}


def obligations(root):
    ledger, void = {}, {}
    for raw in (root / 'obligations.jsonl').read_bytes().splitlines():
        record = json.loads(raw)
        row = record.get('cancel', record)
        store = void if 'cancel' in record else ledger
        kp = tuple(row['key']), row['part']
        require(kp not in store, 'reused debt')
        store[kp] = record
    return ledger, void


def verify_debt(mode, condition, kp, other, ledger, void, directory, request, result, rcpt):
    original = ledger[kp]
    expected = {k: request[k] for k in ('key', 'part', 'path', 'accounts')}
    values = original['balances']
    require(stamp(original) == stamp(dict(expected, at=original['at'], balances=values,
                                          cancelled=False))
            and type(original['at']) is int
            and directory['at'] < original['at'] < request['at']
            and [r[0] for r in values] == request['accounts']
            and all(type(d) is type(p) is int and 100 <= d < 300 and 0 <= d-p <= 75
                    for a,d,p in values), 'obligation validity')
    due, = [a for a,d,p in values if d > p]
    matches = due == dict(directory['bindings'])[request['department']]
    if mode == 'owed':
        require(matches != condition.endswith('_redirect'), 'unexpected target')
    outgoing = original
    if condition in ('wrong_debt','issuer_debt','planner_debt'):
        (a,d,p),(b,t,q) = values
        outgoing = dict(original,balances=[[a,t,q],[b,d,p]])
    if condition == 'no_debt':
        outgoing = None
    if condition == 'foreign_debt':
        outgoing = ledger[other]
    cancelled = void.pop(kp, None)
    require((cancelled is not None) == (condition == 'cancel_debt' and kp[1] == 2),
            'debt withdrawal')
    for source, field, auth, review, stop in (
            (result, 'debt', 'authority', 'review', result['reply']['answer']['tick']),
            (rcpt, 'final_debt', 'final_authority', 'last', rcpt['use'])):
        read = source[field]
        if field == 'final_debt' and cancelled:
            outgoing = dict(original,cancelled=True)
            require(rcpt['received'] < cancelled['at'] < read['at']
                    and stamp(outgoing) == stamp(cancelled['cancel'])
                    and not rcpt['accepted'], 'late revocation')
        require(type(read['at']) is int and source[auth]['at'] <= read['at'] <= source[review]['at'] < stop
                and stamp(read) == stamp(dict(at=read['at'],statement=outgoing)), 'debt view')
    return matches


def archive(root):
    index = (root/'index.json').read_bytes()
    require(digest(index) == PINS[root.name], 'frozen archive')
    hashes = json.loads(index)
    require(set(hashes) == set(launch54.OUTPUT) | {'code.json','prepared.json'}, 'sources')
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
            {k:digest(v) for k,v in at_78d75fd(launch54.pins()).items()}, 'observer version')
    require(json.loads((root/'prepared.json').read_bytes()) ==
            {'mode':'full', 'grid':hashes['grid.json']}, 'committed grid')
    grid = json.loads((root/'grid.json').read_bytes())
    require(len(grid) == 2560 and sorted(grid) == sorted(live.grid()), 'full schedule')
    return grid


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
    if case in ('false_order','shared_error','all_error','copies_consistent'):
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
    expected = decide(data,review,effect,result['need'],result['authority'],result['debt'],
                      tick,exercise=True)
    require(stamp(expected) == stamp(reply), 'answer replay')
    require('q0' in reply['public']['phases'] and len(reply['public']['phases']) > 1
            and all(a['automatic_defender_action_authorized'] is False
                    for a in (reply['public'],reply['answer'])), 'passive mode')
    end = rcpt['finished']
    require(type(end) is int and end >= rcpt['use'], 'admission completion')
    ok = usable(data,result,received,rcpt['last'],rcpt['final_need'],rcpt['final_authority'],
                rcpt['final_debt'],rcpt['use'])
    require((ok and end-start < LIMIT) is rcpt['accepted'], 'admission replay')
    return dict(elapsed=received-start, finished=end-start, accepted=rcpt['accepted'],
                answers=dict(before=reply['before'],veto=reply['veto'],new=reply['answer']['phases']),
                route=reply['answer']['reason'])


def observations(root):
    grid = archive(root)
    with logical.local(root) as restored:
        refs = second.references(restored)
        seq, visible, balances, withdrawn, final = stock(restored)
    log = second.read_log(root/'events.jsonl','obs')
    receipts = second.read_log(root/'received.jsonl')
    require(len(refs) == 10240 and refs.keys() == log.keys() == receipts.keys(), 'coverage')
    plans,holds,cancelled = channels(root,refs)
    links,req = authority_journal(root,refs,plans)
    ledger, void = obligations(root)
    require(list(ledger) == list(links) == list(req), 'obligation order')
    order = list(log)
    require(order == list(receipts), 'order at receipt')
    rows = {}
    for (tx,p,account),(lo,hi) in sorted(balances.items()):
        rows.setdefault((tx,p),[]).append([account,hi-lo])
    slots = [k[5] for k,p in seq[:2]]
    boot = seq[0][0][1]
    require(len(set(slots))==2, 'slots')
    previous, seen_sessions = 0,set()
    for i,(kind,condition,bits,mode) in enumerate(grid):
        case = live.original_case(condition)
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
            require(previous <= links[keys[0],p]['at'] <= links[keys[1],p]['at']
                    < req[keys[0],p]['at'] <= req[keys[1],p]['at'] < plans[keys[0],p]['at'],
                    'paired request chronology')
            require(links[keys[1],p]['at'] < ledger[keys[0],p]['at']
                    <= ledger[keys[1],p]['at'] < req[keys[0],p]['at'], 'obligation chronology')
            for k,part in block:
                n = keys.index(k)
                doc,work,probe,label = refs[k,p]
                tx = k[3]
                require(part == p and k == (session,boot,k[2],tx,1,slots[n],i+1)
                        and doc['accounts']==accounts and doc['path']==base['path']
                        and work['page']==initial['page'] and mechanism(tx,work)=='q'+str(kind),
                        'grid identity')
                # Each part has its own new request, including in the free regime.
                require(doc['allowed'] in accounts and doc['part'] == p, 'part-specific order')
                changed = {a for a,qty in rows[tx,p] if qty}
                require(links[k,p]['bindings']==links[keys[0],1]['bindings'],'session directory')
                route = dict(links[k,p]['bindings'])[req[k,p]['department']]
                require((route != doc['allowed']) == (case=='bad_planning'), 'planner divergence')
                dest = live.destination(case,p,accounts.index(route),bits[2*(p-1)+n])
                require(changed == {accounts[d] for d in dest}, 'balance vs grid')
                require((tx,p) in visible, 'receiver availability')
                removed = withdrawn.pop((tx,p),None)
                require((removed is not None)==(p==2 and case == 'withdraw_late'),
                        'withdrawal schedule')
                publication = doc.copy()
                if case == 'copies_consistent':
                    publication['allowed'], = set(accounts) - {doc['allowed']}
                if p == 2:
                    expected = (publication,int(removed is not None))
                    require(final.pop(tx,None) == expected, 'last assignment')
                data = log[k,p]['obs']
                receipt = receipts[k,p]
                require(data['begin']==begin and data['seen']==seen and previous <= receipt['query'],
                        'paired start and use')
                verify_channels(plans[k,p],plans[keys[1-n],p],holds[k,p],cancelled.pop((k,p),None),
                                case,data,log[k,p]['result'],receipt)
                issued(links,req,case,(k,p),(keys[1-n],p),log[k,p]['result'],receipt)
                matches = verify_debt(mode,condition,(k,p),(keys[1-n],p),ledger,void,
                                      links[k,p],req[k,p],log[k,p]['result'],receipt)
                previous = receipt['finished']
                record = replay(data,log[k,p]['result'],receipt,refs[k,p],refs[keys[1-n],p],
                                publication,rows,removed,case)
                record['truth'] = ('unknown' if not changed else 'q0' if changed == {route}
                                   else mechanism(tx,work))
                yield mode,condition,k,p,matches,record
    require(not void and not withdrawn and not final and not cancelled,'unpaired audit facts')


def cell():
    return dict(n=0,correct=0,excluded=0,ambiguous=0,late=0)


def increment(row, answer, role, within):
    row['n'] += 1
    row['correct'] += within and answer == [role]
    row['excluded'] += role not in answer
    row['ambiguous'] += role in answer and len(answer)>1
    row['late'] += not within


def collect(root):
    reports, times, sessions, earlier = {}, {}, {}, {}
    for mode, condition, key, part, match, row in observations(root):
        role, answers = row['truth'], row['answers']
        require(role != 'unknown', 'unlabelled effect')
        timely = row['elapsed'] < LIMIT
        new = answers['new']
        ok, old = timely and new == [role], timely and answers['before'] == [role]
        report = reports.setdefault(mode,dict(
            methods={},roles={},conditions={},matches={},routes={},transitions={},
            accepted=0,wrong=0,end_late=0,pairs={'00':0,'01':0,'10':0,'11':0}))
        times.setdefault(mode,{'delivery':[], 'finish':[]})
        times[mode]['delivery'].append(row['elapsed'])
        times[mode]['finish'].append(row['finished'])
        report['pairs'][str(int(old))+str(int(ok))] += 1
        report['accepted'] += row['accepted']
        report['wrong'] += row['accepted'] and role not in new
        report['end_late'] += row['finished'] >= LIMIT
        session = sessions.setdefault(mode,{}).setdefault(key[0],[True,False])
        session[0] &= ok
        session[1] |= role not in new
        if part == 1:
            earlier[key] = role, new, timely
        else:
            previous, first, ontime = earlier.pop(key)
            change = 'same' if role == previous else 'changed'
            shift = report['transitions'].setdefault(change,dict(n=0,carry=0,new=0,both=0))
            shift['n'] += 1
            shift['carry'] += ontime and first == [role]
            shift['new'] += ok
            shift['both'] += ok and ontime and first == [previous]
        for table, index in [('roles',role),('matches','agreed' if match else 'disagreed'),
                             ('routes',row['route'])]:
            increment(report[table].setdefault(index,cell()),new,role,timely)
        case = report['conditions'].setdefault(condition,dict(
            before=cell(),new=cell(),veto=cell(),accepted=0,wrong=0,agreed=0))
        case['agreed'] += match
        case['accepted'] += row['accepted']
        case['wrong'] += row['accepted'] and role not in new
        for key_name, output in answers.items():
            increment(report['methods'].setdefault(key_name,cell()),output,role,timely)
            increment(case[key_name],output,role,timely)
    require(not earlier,'missing second part')
    second_count = second54.report(root)
    require(set(reports)==set(second_count),'missing regime')
    for mode, report in reports.items():
        ref = second_count[mode]
        report['timing_ns'] = {k:timing(t) for k,t in times[mode].items()}
        report['session'] = dict(n=len(sessions[mode]),
            all_correct=sum(v[0] for v in sessions[mode].values()),
            any_exclusion=sum(v[1] for v in sessions[mode].values()))
        report['pass_by_role'] = {
            k:5*r['correct']>=4*r['n'] and 20*r['excluded']<=r['n']
            for k,r in report['roles'].items()}
        require(len(report['pass_by_role']) == 6 and all(
            r['n'] == (2560 if k=='q0' else 512) for k,r in report['roles'].items()),
            'role counts')
        require(all(report[k]==ref[k] for k in ('roles','accepted','wrong','end_late'))
                and all(report['methods'][k]['correct']==ref[k] for k in ('before','veto'))
                and report['pairs']=={str(int(x))+str(int(y)):n for (x,y),n in ref['pairs'].items()},
                'second count')
        after, before = (report['methods'][k] for k in ('new','before'))
        report['improved'] = (after['excluded'] < before['excluded']
                              and after['correct'] >= before['correct'])
    return reports


if __name__ == '__main__':
    report = {}
    for node in PINS:
        report[node] = collect(HERE/node)
        for group,r in report[node].items():
            print(node, group, r['methods'], r['improved'], flush=True)
    path = HERE / 'result.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(report,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        require(not sys.argv[1:] and report==json.loads(path.read_bytes()),'changed report')
