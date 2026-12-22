"""Action choices responding to two measured service characteristics."""
import json
from observer import ALL, check, RANKS

WEIGHTS = ((4,0),(0,4),(4,4))
CHANNELS = ('items','grant','lookup','bridge','retain')
DESIGN = [(0,0)]*3+[(1,0),(0,1),(1,1)]


def blank():
    return dict(valid=False, phases={k:ALL.copy() for k in ('base','one','full','robust','field')},
                risk={k:[[sum(sum(w)>r for w in WEIGHTS),3] for r in RANKS] for k in ('base','one','full')},
                automatic_defender_action_authorized=False)


def classify(view, expected):
    target = view['expected']
    check(type(expected) is type(target) is int and target==expected and target in (0,1))
    records = view['samples']
    check(type(records) is list and len(records)==6)
    channel = records[0][0][0]
    phase = 'q'+str(CHANNELS.index(channel)+1)
    for i,rec in enumerate(records):
        if i==4 and rec is None:
            continue
        result,choice = rec
        check(result==[channel,*DESIGN[i]] and all(type(x) is int for x in result[1:])
              and type(choice) is int and choice in (0,1))
    check(all(rec[1]==target for rec in records[:3]))
    answer = blank()
    answer['valid'] = True
    both = ['q0',phase]
    for name,indices in [('base',()),('one',(5,)),('full',(3,4,5))]:
        options = [w for w in WEIGHTS if all(records[i] is None or
            (records[i][1]!=target)==(sum(a*b for a,b in zip(w,records[i][0][1:]))>2)
            for i in indices)]
        check(options)
        answer['phases'][name] = (['q0'] if options==[(4,0)] else
                                  [phase] if options==[(0,4)] else both)
        answer['risk'][name] = [[sum(sum(w)>r for w in options),len(options)] for r in RANKS]
    answer['phases']['robust'] = both
    answer['phases']['field'] = both if records[4] is None else [phase if records[4][1]!=target else 'q0']
    return answer


def align(rows, identity, by_key):
    check(type(rows) is list and len(rows)==2)
    keys = list(zip(identity['tasks'],identity['ops'],strict=True))
    for row in rows:
        check(set(row)=={'op','task','samples','expected'})
    actual = [(r['task'],r['op']) for r in rows]
    check(set(actual)==set(keys) and (by_key or actual==keys))
    return [rows[actual.index(key)] for key in keys]


def estimate(identity, grants, worker, audit, tick, *, by_key=True):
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
        primary = align(worker['reply']['views'],identity,by_key)
        alternate = align(audit['reply']['views'],identity,by_key)
        for i,(left,right) in enumerate(zip(primary,alternate,strict=True)):
            check(json.dumps(left,sort_keys=True)==json.dumps(right,sort_keys=True))
            answer[i] = classify(left,targets[i])
        return answer
    except (ValueError,TypeError,KeyError,IndexError):
        return [blank(),blank()]
