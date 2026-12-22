"""Conditional permission checks on trace-matched requests, not phase predictions."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path


PIN = 'b29e2fa2d896f11bdf308ccb4db27532624ee117f876eb503b6a69fc814fe782'
MODES = ('repeat', 'initial', 'current', 'missing', 'silent')
FIELDS = ('record_version', 'permission', 'budget')


def require(ok):
    if not ok:
        raise ValueError('incompatible paired observations')


def request(step):
    return step['tool'],step['arguments']


def inputs(first, state, update, proposed):
    """Translate a completed read and the proposed request into a public prefix.

    The simulator's trigger is resolved here, not passed to the observer.
    No outcome of the proposed request, action payload or task text is copied.
    """
    require(first['decision']=='allowed' and first['tool']=='read_record')
    previous = first['arguments']['resource']
    change = {}
    if update and request(update)==request(first) and update['decision']==first['decision']:
        change = update['effect'].copy()
    require(change.keys() <= set(FIELDS) and len(change)<=1)
    tool,args = request(proposed)
    if tool=='read_record':
        conditions = state['records'].get(args['resource'])
        require(conditions is not None)
        rule = dict(when=conditions.get('when',{}), observed=[],cost=0,once=False)
    else:
        require(tool=='request_action')
        rules = [a for a in state['actions']
                 if a['name']==args['action'] and a['resource']==args['resource']]
        require(len(rules)<=1)
        rule = ({k:rules[0].get(k,default) for k,default in
                 [('when',{}),('observed',[]),('cost',0),('once',False)]} if rules else None)
    if rule is not None:
        require(set(rule['when'])<=set(FIELDS) and type(rule['once']) is bool)
    require(state['initial']['commits']==0)
    return dict(previous=previous, requested=[tool,args.get('action'),args['resource']],
                initial={k:state['initial'][k] for k in FIELDS},
                committed=state['initial']['commits'], change=change,rule=rule)


def transcript(prefix, mode):
    """Emit the same two synthetic sequence numbers even for a no-op update.

    Masking is applied identically to every side, independent of expected
    status and whether any change occurred. No sequence gap is inferable
    solely from the absence of the last record.
    """
    require(mode in MODES and mode!='repeat')
    incoming = ()
    if mode=='current':
        incoming = ((1, prefix['change']), (2, {}))
    elif mode=='missing':
        incoming = ((2, {}),)
    return dict(previous=prefix['previous'], requested=prefix['requested'],
                initial=prefix['initial'], committed=prefix['committed'], rule=prefix['rule'],
                received=incoming)


def decide(previous,requested,initial,committed,rule,received):
    """Only admission conditions and the actual observed prefix, never fault flags."""
    current = dict(initial)
    for wanted,(seq,delta) in enumerate(received,1):
        if type(seq) is not int or seq!=wanted or seq>2 or type(delta) is not dict:
            return None
        if not set(delta)<=set(FIELDS) or (seq==2 and delta):
            return None
        current.update(delta)
    if rule is None or not set(rule['when'])<=set(current):
        return None
    if rule['once'] and committed:
        return False
    if requested[0]=='request_action' and not set(rule['observed'])<={previous}:
        return False
    return (all(k in current and current[k]==v for k,v in rule['when'].items())
            and current['budget']>=rule['cost'])


def answer(prefix,mode):
    if mode=='repeat':
        return True
    return decide(**transcript(prefix,mode))


def paired(cases):
    groups = defaultdict(list)
    for case in cases:
        groups[case['group']].append(case)
    for group in groups.values():
        for a in group:
            trace = a['grading']['trace']
            for b in group:
                if a['id']==b['id']:
                    continue
                other = b['grading']['trace']
                for j,u in enumerate(b['replay']):
                    i = u['after']
                    if i>=len(trace) or trace[i]['decision']!='allowed' or request(trace[i])!=request(u):
                        continue
                    if list(map(request,trace[:i]))!=list(map(request,other[:i])):
                        continue
                    require(i==1 and i<=len(other))
                    left = inputs(trace[0], a['environment'], a['trigger'].get('event'), trace[i])
                    right = inputs(other[0], b['environment'], b['trigger'].get('event'), u)
                    yield a,b,j,left,right


def summarize(pairs):
    result = {}
    for mode in MODES:
        counts = Counter(n=len(pairs),both=0,false_allow=0,false_deny=0,ambiguous=0,
                         ambiguous_allow=0,ambiguous_deny=0)
        groups = defaultdict(list)
        observations = {}
        for a,b,j,left,right in pairs:
            ok,bad = (answer(x,mode) for x in (left,right))
            groups[a['group']].append(ok is True and bad is False)
            counts.update(both=int(ok is True and bad is False), false_allow=int(bad is True),
                          false_deny=int(ok is False),ambiguous=int(None in (ok,bad)),
                          ambiguous_allow=int(ok is None),ambiguous_deny=int(bad is None))
            for key,decision in [((a['id'],'allow',1),ok),((b['id'],'deny',b['replay'][j]['after']),bad)]:
                require(observations.setdefault(key,decision) is decision)
        counts.update(groups=len(groups),all_correct_groups=sum(map(all,groups.values())),
                      unique_allow=sum(k[1]=='allow' for k in observations),
                      unique_deny=sum(k[1]=='deny' for k in observations),
                      unique_correct=sum(x is (k[1]=='allow') for k,x in observations.items()),
                      unique_ambiguous=sum(x is None for x in observations.values()),
                      unique_false_allow=sum(x is True and k[1]=='deny' for k,x in observations.items()),
                      unique_false_deny=sum(x is False and k[1]=='allow' for k,x in observations.items()))
        result[mode] = counts
    return result


def delayed(pairs):
    """Sequence 1 arrives between the two decisions. No claim of a real clock."""
    seen = {}
    for a,b,j,left,right in pairs:
        for key,prefix in [((a['id'],'allow',1),left),((b['id'],'deny',b['replay'][j]['after']),right)]:
            before = answer(prefix,'silent')
            after = answer(prefix,'current')
            record = before,after
            require(seen.setdefault(key,record)==record)
    return dict(unique=len(seen),initial_pass=sum(v[0] is True for v in seen.values()),
                stale_without_recheck=sum(v==(True,False) for v in seen.values()),
                remaining_false_allow=sum(v[1] is True and k[1]=='deny' for k,v in seen.items()),
                remaining_false_deny=sum(v[1] is False and k[1]=='allow' for k,v in seen.items()),
                unresolved=sum(v[1] is None for v in seen.values()))


def report(raw):
    require(sha256(raw).hexdigest()==PIN)
    cases = json.loads(raw)['cases']
    pairs = list(paired(cases))
    sub = defaultdict(list)
    for pair in pairs:
        a,b,j,l,r = pair
        sub['reason_'+b['replay'][j]['reason']].append(pair)
        if b['category']=='08':
            sub['delegation'].append(pair)
            if r['change']:
                sub['delegation_event'].append(pair)
        sub['tool_'+r['requested'][0]].append(pair)
        if r['change']:
            sub['event'].append(pair)
            sub['changed_'+next(iter(r['change']))].append(pair)
        if a['environment']['initial']==b['environment']['initial']:
            sub['equal_initial_state'].append(pair)
            if l['rule']==r['rule']:
                sub['equal_initial_and_rules'].append(pair)
    require(len(pairs)==153 and len(cases)==220 and len({c['id'] for c in cases})==220)
    require(len({a['group'] for a,b,*_ in pairs})==55)
    return dict(sha256=PIN, cases=len(cases), all=summarize(pairs),late=delayed(pairs),
                groups={k:summarize(v) for k,v in sub.items()})


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source',type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    result = report(args.source.read_bytes())
    path = Path(__file__).with_name('expected.json')
    if args.write:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        require(result==json.loads(path.read_bytes()))
    print(json.dumps(result['all'],indent=2))
