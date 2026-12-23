"""Audit observed authority, delivery and use without changing a recorded decision."""
import json
from pathlib import Path
import sys

import launch53
sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'closed_loop'))
try:
    from sender.source_history import at_78d75fd
finally:
    sys.path.pop(0)
import logical
import driver53 as live
import second
from second import require, database, mechanism
from common45 import digest
from workflow_phase_review.task_effect import stamp, LIMIT

HERE = Path(__file__).resolve().parent
TABLES = {
    'internal':'b5a2347cbc9a5ebd754ddc7622f75f81476e43a56c55754a7ac69585da7adba4',
    'mtd':'1fe0062afdbcdd0fa9da0ca0c1d9e22baf5da4ab177fb83b788e4752253e4462',
}
PINS = {
    'internal':'411bb1a3c9ed5be29f881416d9e0924237790791f1c68187dd7d5944390a7efc',
    'mtd':'4128bcdeeff9ab8081f1d2dd939f4d4a179798012306b92bbccd5e8fb0680ea9',
}


def archive(root):
    index = (root/'index.json').read_bytes()
    require(digest(index) == PINS[root.name], 'frozen archive')
    hashes = json.loads(index)
    require(set(hashes) == set(launch53.OUTPUT) | {'code.json','prepared.json'}, 'sources')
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
            {k:digest(v) for k,v in at_78d75fd(launch53.pins()).items()}, 'observer version')
    require(json.loads((root/'prepared.json').read_bytes()) ==
            {'mode':'full', 'grid':hashes['grid.json']}, 'committed grid')
    grid = json.loads((root/'grid.json').read_bytes())
    require(len(grid) == 2560 and sorted(grid) == sorted(live.grid()), 'full schedule')
    return grid


sys.path.insert(0,str(HERE.parent))
from authority51.audit import stock, delivery, score, timing


def channels(root,refs):
    plans = second.read_log(root/'intent.jsonl')
    holds, cancelled = {}, {}
    for raw in (root/'reserved.jsonl').read_bytes().splitlines():
        obj = json.loads(raw)
        row = obj.get('cancel',obj)
        key = tuple(row['key']),row['part']
        bucket = cancelled if 'cancel' in obj else holds
        require(key not in bucket, 'duplicate hold')
        bucket[key] = obj
    require(holds.keys()==plans.keys()==refs.keys(),'channel coverage')
    for kp,need in plans.items():
        doc,work,probe,label = refs[kp]
        scope = {k:doc[k] for k in ('key','part','path','accounts')}
        require(need==dict(scope,at=need['at'],stock=need['stock']) and
                [r[0] for r in need['stock']]==doc['accounts'], 'scope')
        want, = [(acct,t-v) for acct,v,t in need['stock'] if t>v]
        hold = holds[kp]
        require(want[0]==doc['allowed'] and hold==dict(
            scope,at=hold['at'],account=want[0],units=want[1],revoked=False)
            and need['at']<hold['at']<doc['at'], 'closed intent')
    return plans,holds,cancelled


def verify_channels(plan,neighbor,hold,cancel,case,obs,result,rc):
    phase = obs['part']
    published, reserved = plan,hold
    if case=='foreign_plan':
        published = neighbor
    if case=='no_plan':
        published = None
    if case in ('joint_error','all_error','wrong_plan','pair_consistent','copies_consistent'):
        published = dict(plan,stock=[[acct,2*r-v,r] for acct,v,r in plan['stock']])
    if case=='no_hold':
        reserved = None
    if case in ('joint_error','all_error','wrong_hold','pair_consistent','copies_consistent'):
        other, = set(hold['accounts']) - {hold['account']}
        reserved = dict(hold,account=other)
        if case in ('pair_consistent','copies_consistent'):
            reserved['units'], = [target-qty for a,qty,target in published['stock'] if a==other]
    read = result['need']
    final = rc['final_need']
    require(stamp(read)==stamp(dict(at=read['at'],plan=published,hold=reserved)),
            'planning view')
    require((cancel is not None)==(case=='cancel_hold' and phase==2),'hold validity')
    if cancel is not None:
        reserved = dict(hold,revoked=True)
        require(rc['received'] < cancel['at'] < final['at']
                and cancel['cancel']==reserved and not rc['accepted'], 'cancel')
    require(stamp(final)==stamp(dict(at=final['at'],plan=published,hold=reserved)),
            'last planning view')
    first = result['effect']['at'] if result['effect'] else obs['arrived']
    last = result['review']['at'] if result['review'] else result['reply']['answer']['tick']-1
    end = rc['last']['at'] if rc['last'] else rc['use']-1
    require(first <= read['at'] <= last and rc['received'] <= final['at'] <= end,'view times')


def authority_journal(root, refs, plans):
    links = second.read_log(root/'register.jsonl')
    req = second.read_log(root/'requests.jsonl')
    require(links.keys() == req.keys() == refs.keys(), 'source roster')
    for kp, reg in links.items():
        doc, work, probe, label = refs[kp]
        scope = {k:doc[k] for k in ('key','part','path','accounts')}
        row = req[kp]
        require(reg == dict(scope,at=reg['at'],bindings=reg['bindings'])
                and row == dict(scope,at=row['at'],department=row['department'])
                and type(reg['at']) is int and type(row['at']) is int
                and reg['at'] < row['at'] < plans[kp]['at'], 'source publication')
        deps, accounts = zip(*reg['bindings'])
        require(len(deps)==len(set(deps))==2 and set(accounts)==set(doc['accounts'])
                and row['department'] in deps and not set(deps).intersection(accounts),
                'invalid directory')
    return links, req


def issued(links, req, case, kp, other, result, rcpt):
    reg, order = links[kp], req[kp]
    expected = dict(register=reg, request=order, register_hash=stamp(reg), request_hash=stamp(order))
    if case == 'register_swap':
        (a,x),(b,y) = reg['bindings']
        expected['register'] = dict(reg,bindings=[[a,y],[b,x]])
    if case in ('request_swap','issuer_error'):
        changed, = set(dict(reg['bindings'])) - {order['department']}
        expected['request'] = dict(order, department=changed)
        if case == 'issuer_error':
            expected['request_hash'] = stamp(expected['request'])
    if case == 'no_request':
        expected.update(request=None,request_hash=None)
    if case == 'neighbor_request':
        expected.update(request=req[other], request_hash=stamp(req[other]))
    first, last = result['authority'], rcpt['final_authority']
    for item in (first,last):
        require(type(item['at']) is int and stamp(item)==stamp(dict(expected,at=item['at'])),
                'wrong authority read')
    t = result['reply']['answer']['tick']
    require(result['need']['at'] <= first['at'] < t
            and rcpt['final_need']['at'] <= last['at'] < rcpt['use']
            and (not result['review'] or first['at'] <= result['review']['at'])
            and (not rcpt['last'] or last['at'] <= rcpt['last']['at']), 'authority cutoff')


def stress(case, data, result, label):
    """Same archived inputs, no promises about the receipt time for altered decisions."""
    if case not in ('copies_consistent','clean'):
        return None
    auth = dict(result['authority'])
    if case == 'copies_consistent':
        auth.update(request=None,request_hash=None)
    else:
        d = auth['register']
        (a,x),(b,y) = d['bindings']
        d = dict(d,bindings=[[a,y],[b,x]])
        auth.update(register=d,register_hash=stamp(d))
    revised = live.estimate(data,result['review'],result['effect'],result['need'],auth,
                            result['reply']['answer']['tick'],exercise=True)
    require(not revised['automatic_defender_action_authorized'], 'unexpected control')
    return revised['phases']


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
    require(stamp(live.predict(data,review,effect,result['need'],result['authority'],tick)) == stamp(reply), 'answer replay')
    require('q0' in reply['public']['phases'] and len(reply['public']['phases']) > 1
            and all(a['automatic_defender_action_authorized'] is False
                    for a in (reply['public'],reply['answer'])), 'passive mode')
    accepted = live.usable(data,review,effect,result['need'],result['authority'],reply['answer'],received,
                           rcpt['last'],rcpt['final_need'],rcpt['final_authority'],rcpt['use'])
    require(accepted is rcpt['accepted'], 'consumer check')
    return dict(truth=label, elapsed=received-start, use=rcpt['use']-start, accepted=accepted,
                answers=dict(before=reply['before'],raw=reply['raw'],verified=reply['answer']['phases']),
                route=reply['answer']['reason'],stress=stress(case,data,result,label), removed=removed is not None)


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
            require(previous <= links[keys[0],p]['at'] <= links[keys[1],p]['at']
                    < req[keys[0],p]['at'] <= req[keys[1],p]['at'] < plans[keys[0],p]['at'],
                    'paired request chronology')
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
                require(links[k,p]['bindings']==links[keys[0],1]['bindings'],'session directory')
                route = dict(links[k,p]['bindings'])[req[k,p]['department']]
                require((route != doc['allowed']) == (case=='bad_planning'), 'planner divergence')
                dest = live.destination(case,p,accounts.index(route),bits[2*(p-1)+n])
                require(changed == {accounts[d] for d in dest}, 'balance vs grid')
                require(((tx,p) in visible) == (case!='no_effect'), 'receiver availability')
                removed = withdrawn.pop((tx,p),None)
                require((removed is not None)==(p==2 and case in ('withdraw','withdraw_late')),
                        'withdrawal schedule')
                publication = doc.copy()
                if case == 'stale':
                    publication = refs[k,1][0]
                elif case in ('shared_error','all_error','copies_consistent'):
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
                verify_channels(plans[k,p],plans[keys[1-n],p],holds[k,p],cancelled.pop((k,p),None),
                                case,data,log[k,p]['result'],receipt)
                issued(links,req,case,(k,p),(keys[1-n],p),log[k,p]['result'],receipt)
                previous = receipt['use']
                record = replay(data,log[k,p]['result'],receipt,refs[k,p],refs[keys[1-n],p],
                                publication,rows,removed,case)
                record['truth'] = ('unknown' if not changed else 'q0' if changed == {route}
                                   else mechanism(tx,work))
                yield case,k,p,record
    require(not withdrawn and not final and not cancelled,'unpaired audit facts')


def summary(root):
    roles, methods, conditions, shifts, first = {}, {}, {}, {}, {}
    unlabelled = 0
    cases, routes, methods_by_role, matched = {}, {}, {}, {}
    elapsed = {'1':[], '2':[]}
    strata,acceptance,delta = {},{},{}
    for old in (True,False):
        strata['original' if old else 'added'] = {}
    use, excluded, routine = [],set(),set()
    for case,k,p,r in observations(root):
        on = r['elapsed'] < LIMIT
        elapsed[str(p)].append(r['elapsed'])
        use.append(r['use'])
        truth, answers = r['truth'],r['answers']
        current = answers['verified']
        if r['stress'] is not None:
            ctrl = cases.setdefault(case, dict(n=0, correct=0, excluded=0, ambiguous=0))
            ctrl['n'] += 1
            ctrl['correct'] += r['stress'] == [truth]
            ctrl['excluded'] += truth not in r['stress']
            ctrl['ambiguous'] += len(r['stress'])>1 and truth in r['stress']
        event = ('owner' if r['removed'] else 'hold' if case=='cancel_hold' and p==2 else 'active')
        b = acceptance.setdefault(event,dict(total=0,accepted=0,wrong=0,timely_singleton=0))
        b['total'] += 1
        b['accepted'] += r['accepted']
        b['wrong'] += r['accepted'] and truth!='unknown' and truth not in current
        b['timely_singleton'] += on and len(current)==1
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
        score(routes,r['route'],truth,current,on)
        entry = matched.setdefault(k[0],dict(n=0,correct=0,excluded=0))
        entry['n'] += 1
        entry['correct'] += on and current == [truth]
        entry['excluded'] += truth not in current
        both = ('success' if on and answers['before']==[truth] else 'miss')+'_'+(
            'success' if on and current==[truth] else 'miss')
        delta[both] = delta.get(both,0) + 1
        group = strata['original' if case in live.OLD else 'added']
        for method,answer in answers.items():
            score(methods,method,truth,answer,on)
            score(methods_by_role.setdefault(method,{}),truth,truth,answer,on)
            score(group,method,truth,answer,on)
            score(conditions.setdefault(case,{}),method,truth,answer,on)
    require(not first and len(roles)==6, 'role coverage')
    passed = {k: 5*c['correct']>=4*c['n'] and 20*c['excluded']<=c['n'] for k,c in roles.items()}
    return dict(roles=roles,methods=methods,conditions=conditions,pass_by_role=passed,
                strata=strata,acceptance=acceptance,paired=delta,
                timing_ns={p:timing(t) for p,t in elapsed.items()}, use_ns=timing(use),
                shifts=shifts, unlabelled=unlabelled, counterfactual=cases, routes=routes,
                methods_by_role=methods_by_role, sessions=len(matched),
                sessions_all_labelled_correct=sum(s['n']==s['correct'] for s in matched.values()),
                sessions_any_exclusion=sum(s['excluded']>0 for s in matched.values()),
                sessions_with_routine=len(routine), sessions_excluding_routine=len(excluded))


def main():
    report = {}
    for name in PINS:
        root = HERE/name
        row = summary(root)
        import second53 as recount
        other = recount.report(root)
        require(row['roles']==other['roles'] and row['unlabelled']==other['unlabelled'],
                'independent recount')
        checks = row['acceptance']
        require(other['n']==10240 and other['accepted']==sum(x['accepted'] for x in checks.values())
                and other['wrong_accepted']==sum(x['wrong'] for x in checks.values())
                and other['revoked_accepted']==checks['owner']['accepted']
                and other['revoked_total']==checks['owner']['total'],'acceptance recount')
        print(name,row['methods'],row['shifts'],row['pass_by_role'])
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
