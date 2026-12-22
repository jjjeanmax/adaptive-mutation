"""Passive two-task observer. A route is not an incident ground truth."""
from itertools import product

ALL = ['q'+str(i) for i in range(6)]
ARMS = ('base','separate','joint','robust')
POLICIES = ('open','separate','joint','local')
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


def resolve(ledger, candidates):
    """Project all complete injective assignments, with no order tie-breaks."""
    check(len(candidates)==2 and all(type(c) is list and len(c)==len(set(c))
          and all(i in ledger for i in c) for c in candidates))
    feasible = [(a,b) for a,b in product(*candidates) if a!=b]
    return [sorted({ledger[z[i]] for z in feasible}) for i in (0,1)]


def blank():
    return dict(phases={arm:ALL.copy() for arm in ARMS},directions=[],valid=False,
                automatic_defender_action_authorized=False)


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
            check(all(body[k]==v for k,v in identity.items()) and type(body['version']) is int)
            used.append(body['nonce'])
        permit = grants['reply']
        expected = permit['expected']
        ids = permit['tickets']
        check(type(expected) is int and expected in (0,1) and len(ids)==2
              and all(type(pair) is list and len(pair)==2 for pair in ids))
        used += ids[0]+ids[1]
        check(all(type(x) is str and x.strip() for x in used) and len(set(used))==len(used))
        ledger = {token:j for j in (0,1) for token in ids[j]}
        views = worker['reply']['views']
        check(len(views)==2 and audit['reply']['views']==views)
        kinds = [mechanism(x['result']) for x in views]
        check([mechanism(x['result']) for x in audit['reply']['views']]==kinds)
        for i,v in enumerate(views):
            check(set(v)=={'op','task','result','seen'} and v['op']==identity['ops'][i]
                  and v['task']==identity['tasks'][i])
        names = [v['seen'] for v in views]
        paths = resolve(ledger,names)
        for i,k in enumerate(kinds):
            def infer(y):
                return sorted({'q0' if t==expected else k for t in y}) if y else ['q0',k]
            answer[i].update(valid=True,directions=paths[i],phases=dict(
                base=['q0',k], separate=infer([ledger[t] for t in names[i]]),
                joint=infer(paths[i]),robust=['q0',k]))
    except (ValueError,TypeError,KeyError,IndexError):
        return [blank(),blank()]
    return answer
