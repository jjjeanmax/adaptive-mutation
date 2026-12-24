"""Standalone reader for PLAN118. All derivations below use the Python standard library."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
import json
import re
import sys

TTL=250_000_000
WIDTHS=(0,4,16)
ROLES=(0,3,5)
MODES=('early','late','lost','other')
RULES=('ttl','open','check')
STAGES=('first','second_before','second_followup','second_result')
EMPTY=[None,list(range(6)),None]
PERSONAL={0:(),3:(4,),5:(16,)}
DATA=bytes(range(64))
VALUES={0:bytes([len(DATA)//16]).hex(),
        4:b''.join(DATA[i:i+4] for i in range(0,len(DATA),16)).hex(),
        16:DATA.hex()}


def require(ok,reason):
    if not ok:
        raise ValueError(reason)


def fields(d,spec):
    require(type(d) is dict and d.keys()==set(spec.split()),'record fields')


def array(values,n):
    require(type(values) is list and len(values)==n,'array shape')


def number(v):
    require(type(v) is int and v>=0,'nonnegative integer expected')
    return v


def identifier(value):
    require(type(value) is str and re.fullmatch('[a-f0-9]{16}',value),'hex identifier')
    return value


def ordered(*stamps):
    require(all(a<b for a,b in zip(stamps,stamps[1:])),'clock sequence')


def products(width,role):
    return [VALUES[k] for k in sorted({width,*PERSONAL[role]})]


def estimate(width,seen):
    # The role is deliberately not an input. An identical result can have two explanations.
    return [role for role in ROLES if products(width,role)==seen]


def operation(op,mode,width,task,other):
    fields(op,'call role begin computed finish products opened offered delivered')
    identifier(op['call'])
    require(number(op['role']) in ROLES and op['products']==products(width,op['role']),
            'products or assignment')
    begin,computed,delivered,finish=(number(op[k]) for k in ('begin','computed','delivered','finish'))
    ordered(begin,computed,delivered,finish)
    if mode=='lost':
        require(op['offered'] is None and op['opened'] is None,'loss')
    else:
        expected=other if mode=='other' else task
        require(identifier(op['offered'])==expected,'opening task')
        ordered(begin,number(op['opened']),computed)


def expected(worker,task,width,ask,actual,rule):
    """Select the last delivered evidence, then apply invalidations independently."""
    history=[op for op in worker if op['delivered']<ask]
    if not history:
        return EMPTY
    op=history[-1]
    expiry=op['delivered']+TTL
    if ask>=expiry:
        return EMPTY
    if rule!='ttl' and any(v['opened'] is not None and v['opened']<ask and
                          v['offered']==task and v['begin']>op['begin'] for v in worker):
        return EMPTY
    if rule=='check' and op['call']!=actual['call']:
        return EMPTY
    return [op['call'],estimate(width,op['products']),expiry]


def validate(row):
    """Return no observations to the caller until both workers and all 24 answers pass."""
    fields(row,'session tasks width mode workers reads')
    tasks,width,mode,workers,reads=(row[k] for k in ('tasks','width','mode','workers','reads'))
    require(number(width) in WIDTHS and mode in MODES,'assignment')
    array(tasks,2)
    array(workers,2)
    array(reads,4)
    names=[identifier(row['session']),*map(identifier,tasks)]
    clocks=[]
    for item in reads:
        fields(item,'ask received answers')
        array(item['answers'],2)
        clocks.extend((number(item['ask']),number(item['received'])))
    ordered(*clocks)
    a0,z0,a1,z1,a2,z2,a3,z3=clocks
    observations=[]
    for i,worker in enumerate(workers):
        array(worker,2)
        x,y=worker
        operation(x,'early',width,tasks[i],tasks[1-i])
        operation(y,mode,width,tasks[i],tasks[1-i])
        names.extend((x['call'],y['call']))
        ordered(x['delivered'],a0,z0,x['finish'],y['begin'],a1,z1,a2,z2,
                y['computed'],y['delivered'],a3,z3,y['finish'])
        if mode=='late':
            ordered(z1,y['opened'],a2)
        elif mode!='lost':
            ordered(y['opened'],a1)
        for j,item in enumerate(reads):
            actual=worker[int(j>0)]
            ans=item['answers'][i]
            array(ans,3)
            for rule,given in zip(RULES,ans,strict=True):
                array(given,3)
                want=expected(worker,tasks[i],width,item['ask'],actual,rule)
                # Python treats 0 and False and 0.0 as equal. Disallow them explicitly.
                require(given==want and all(type(q) is int for q in given[1])
                        and (given[2] is None or type(given[2]) is int),'answer mismatch')
                observations.append((rule,STAGES[j],actual['role'],x['role']==y['role'],
                                     given[0]==actual['call'],given,item['received']))
    # The coordinator waits for both workers before entering the next stage.
    # Equal timestamps on distinct workers within a single stage are allowed.
    first,second=zip(*workers,strict=True)
    ordered(max(op['finish'] for op in first),min(op['begin'] for op in second))
    for pair in (first,second):
        if pair[0]['opened'] is not None:
            ordered(max(op['begin'] for op in pair),min(op['opened'] for op in pair))
            ordered(max(op['opened'] for op in pair),min(op['computed'] for op in pair))
        ordered(max(op['computed'] for op in pair),min(op['delivered'] for op in pair))
    require(len(set(names))==7,'identity reuse')
    design=(width,mode,*(v['role'] for worker in workers for v in worker))
    return design,names,observations


def classify(role,same,current,answer,received):
    """Keep provenance, agreement with the role and freshness at receipt separate."""
    call,phases,expires=answer
    singleton=len(phases)==1
    bound=call is not None
    return Counter(n=1,empty=int(not bound),ambiguous=int(bound and not singleton),
                   singleton=int(singleton),stale_call=int(bound and not current),
                   stale_singleton=int(singleton and not current),
                   stale_equal_role_hit=int(singleton and not current and role in phases and same),
                   hit=int(singleton and current and role in phases and received<expires),
                   code_hit=int(singleton and role in phases),excluded=int(role not in phases),
                   expired_at_receipt=int(bound and received>=expires))


def object_fields(items):
    result=dict(items)
    require(len(items)==len(result),'duplicate JSON field')
    return result


def audit(path):
    """Verify the complete Cartesian plan on one NDJSON file. Never persist raw examples."""
    remaining=set(product(WIDTHS,MODES,ROLES,ROLES,ROLES,ROLES))
    used=set()
    counts=Counter()
    by_rule={m:{stage:Counter() for stage in STAGES} for m in RULES}
    modes={m:{rule:Counter() for rule in RULES} for m in MODES}
    by_role={rule:{str(w):{str(q):Counter() for q in ROLES} for w in WIDTHS} for rule in RULES}
    digest=sha256()
    with Path(path).open('rb') as src:
        for i,line in enumerate(src,1):
            try:
                require(i<=972 and line.strip(),'blank or extra session')
                row=json.loads(line.decode('utf8'),object_pairs_hook=object_fields)
                key,names,obs=validate(row)
                require(key in remaining and used.isdisjoint(names),'duplicate design or identifier')
            except (ValueError,TypeError,KeyError,RecursionError) as err:
                raise ValueError(f'line {i}: {err}') from err
            remaining.remove(key)
            used.update(names)
            digest.update(line)
            counts.update(sessions=1,tasks=2,calls=4,reads=4,answers=len(obs))
            width,mode=key[:2]
            for rule,stage,role,same,current,reply,at in obs:
                metrics=classify(role,same,current,reply,at)
                by_rule[rule][stage].update(metrics)
                by_role[rule][str(width)][str(role)].update(metrics)
                if stage=='second_before':
                    modes[mode][rule].update(metrics)
    require(not remaining and len(used)==972*7 and counts['answers']==972*24,'incomplete design')
    return dict(sha256=digest.hexdigest(),counts=counts,stages=by_rule,
                first_read_of_second=modes,width_role=by_role)


if __name__=='__main__':
    source,=sys.argv[1:]
    print(json.dumps(audit(source),sort_keys=True,indent=2,allow_nan=False))
