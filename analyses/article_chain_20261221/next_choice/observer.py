"""Separate forecasts of downstream choice and labels. No automatic action."""

ALL = ['q'+str(i) for i in range(6)]
ARMS = ('base','one','full','robust')
POLICIES = ('open','one','full','local')
DEADLINE = 250_000_000


def check(ok):
    if not ok:
        raise ValueError('inconsistent operation scope')


def mechanism(x):
    # Return values are confirmed by a separate read before this call.
    flags = (x==['items',2], x==['grant',0] or x==['grant',1], x==['lookup',77],
             x==['bridge',1], x==['retain',21])
    check(type(x) is list and len(x)==2 and type(x[1]) is int and sum(flags)==1)
    return 'q'+str(flags.index(True)+1)


RANKS = (1,3,5,7)
SUPPORT = list(range(1,8))


def estimate_view(target, result, probes):
    action = mechanism(result)
    check(type(probes) is list and len(probes)==6 and all(
        type(x) is int and x in (0,1) or i==4 and x is None for i,x in enumerate(probes)))
    check(type(target) is int and target in (0,1) and probes[:3]==[target]*3)
    weights = {}
    phases = {}
    for arm,indices in [('base',()),('one',(4,)),('full',(3,4,5))]:
        allowed = [w for w in SUPPORT if all(probes[i] is None or
                   (probes[i]!=target)==(w>(i-2)*2) for i in indices)]
        check(allowed)
        weights[arm] = allowed
        phases[arm] = (['q0'] if max(allowed)<4 else [action] if min(allowed)>4 else ['q0',action])
    phases['robust'] = ['q0',action]
    return output(weights,phases,True)


def output(weights, phases, valid):
    risk = {arm:[[sum(w>r for w in values),len(values)] for r in RANKS] for arm,values in weights.items()}
    return dict(valid=valid, phases=phases, risk=risk, automatic_defender_action_authorized=False)


def blank():
    return output({a:SUPPORT for a in ARMS[:3]}, {a:ALL.copy() for a in ARMS}, False)


def accepts(answer,rank):
    choice = {}
    for name in ('one','full'):
        n,d = answer['risk'][name][RANKS.index(rank)]
        choice[name] = answer['valid'] and 2*n<d
    return choice


def estimate(identity, grants, worker, audit, tick):
    answer = [blank(),blank()]
    try:
        check(type(tick) is int and tick>=0 and set(identity)=={'session','tasks','ops','version'})
        check(len(identity['tasks'])==len(identity['ops'])==2 and type(identity['version']) is int
              and identity['version'] in (1,2))
        used = [identity['session'],*identity['tasks'],*identity['ops']]
        prev = 0
        for record, peer in zip((grants,worker,audit),('source','worker','audit')):
            sent,arrived = record['sent_ns'],record['arrived_ns']
            check(type(sent) is type(arrived) is int and prev<=sent<=arrived<tick
                  and tick-sent<5_000_000_000 and record['peer']==peer)
            prev = arrived
            body = record['reply']
            req = record['request']
            check(all(body[k]==v==req[k] for k,v in identity.items())
                  and type(body['version']) is type(req['version']) is int and body['nonce']==req['nonce'])
            used.append(body['nonce'])
        check(all(type(x) is str and x.strip() for x in used) and len(set(used))==len(used))
        targets = grants['reply']['expected']
        check(len(targets)==2 and worker['request']['expected']==targets)
        check(len(worker['reply']['views'])==len(audit['reply']['views'])==2)
    except (ValueError,TypeError,KeyError,IndexError):
        return answer
    for i in (0,1):
        try:
            view = worker['reply']['views'][i]
            seen = audit['reply']['views'][i]
            check(view==seen and set(view)=={'task','op','expected','result','probes'}
                  and view['task']==identity['tasks'][i] and view['op']==identity['ops'][i]
                  and view['expected']==targets[i] and type(targets[i]) is int)
            for record in (view,seen):
                check(type(record['expected']) is int)
                answer[i] = estimate_view(targets[i],record['result'],record['probes'])
        except (ValueError,TypeError,KeyError,IndexError):
            answer[i] = blank()
    return answer
