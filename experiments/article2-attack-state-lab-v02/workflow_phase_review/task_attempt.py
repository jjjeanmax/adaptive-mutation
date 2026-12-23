"""Passive per-attempt attribution. Never infer an attack from a missing order."""
from .task_quota import ALL, ERRORS, bound, names, natural, pending, require, valid_key

ARMS = ('revision', 'direct', 'posting', 'combined')


def _number(i):
    return natural(i) and i > 0


def _context(payload):
    require(type(payload) is dict and set(payload)=={'scope','live','orders','routes','postings'},
            'unexpected input')
    s = payload['scope']
    require(type(s) is dict and set(s)=={'key','nonce','resource','accounts'}
            and valid_key(s['key']) and names(s['accounts']) and len(s['accounts'])==2
            and names([*s['accounts'],s['resource'],s['nonce'],*s['key'][:4],s['key'][5]]),
            'coordinates')
    live = payload['live']
    require(bound(live,s,{'revision','request'}) and _number(live['revision']), 'revision')
    q = pending(s,live['request'])
    return s,q,live['request']['destination']


def _event(s, row, fields):
    require(type(row) is dict and set(row)==fields|{'group','attempt'},'event')
    group = row['group']
    require(type(group) is list and len(group)==5 and _number(group[3]) and
            group==s['key'][:3]+[s['key'][4],s['resource']], 'foreign revision')
    a = row['attempt']
    require(type(a) is list and len(a)==4 and names([a[0],a[1],a[3]]) and _number(a[2]),
            'attempt')
    return tuple(a)


def _grant(s, orders, routes, key):
    """Hide attempt keys from the revision baseline. Keep conflicting witnesses."""
    require(type(orders) is list and type(routes) is list,'records')
    table = {}
    for r in routes:
        require(type(r) is dict and set(r)=={'ticket','destination'} and names([r['ticket']])
                and r['destination'] in s['accounts'],'destination')
        require(table.setdefault(r['ticket'],r['destination'])==r['destination'],'two destinations')
    # Revision control has no per-attempt history and can only require consensus.
    targets, history, links = set(), {}, {}
    for r in orders:
        a = _event(s,r,{'version','ticket'})
        v,ticket = r['version'],r['ticket']
        require(_number(v) and (ticket is None or names([ticket])), 'sequence')
        if key is not None and ticket is not None:
            links.setdefault(ticket,set()).add((a,v))
        if key is None:
            if ticket is None or ticket not in table:
                return None,'unresolved'
            targets.add(table[ticket])
        elif a==key:
            require(history.setdefault(v,ticket)==ticket,'fork')
    if key is None:
        return (next(iter(targets)),'observed') if len(targets)==1 else (None,'unresolved')
    if not history:
        return None,'missing'
    require(all(len(links[t])==1 for t in history.values() if t is not None),'reused ticket')
    require(len(history)==max(history),'gap')
    ticket = history[len(history)]
    if ticket is None:
        return None,'withdrawn'
    require(None not in history.values(),'reuse after withdrawal')
    require(ticket in table,'unlinked route')
    return table[ticket],'observed'


def _posting(s, rows, key):
    require(type(rows) is list,'postings')
    seen=set()
    for r in rows:
        a=_event(s,r,{'before','after'})
        if a!=key:
            continue
        x,y=r['before'],r['after']
        require(type(x) is list and type(y) is list and len(x)==len(y)==2
                and all(natural(i) for i in x+y), 'balances')
        diff=[b-a for a,b in zip(x,y)]
        require(diff in ([0,1],[1,0]),'movement')
        seen.add((tuple(x),tuple(y),s['accounts'][diff.index(1)]))
    require(len(seen)<=1,'two postings')
    return next(iter(seen))[2] if seen else None


def predict(payload, method, *, exercise=False):
    """A trusted caller supplies one immutable cut of records already received."""
    out=dict(phases=list(ALL), reason='outside_exercise', automatic_defender_action_authorized=False)
    if exercise is not True:
        return out
    out['reason']='invalid'
    try:
        require(method in ARMS,'arm')
        s,q,used=_context(payload)
        key=tuple(s['key'][3:4]+s['key'][5:]+[s['nonce']])
        out['phases']=['q0',q]
        charge=grant=None
        if method!='revision' and method!='direct':
            charge=_posting(s,payload['postings'],key)
        if method!='posting':
            grant,why=_grant(s,payload['orders'],payload['routes'],None if method=='revision' else key)
            if why=='withdrawn':
                out['reason']=why
                return out
        candidates={x for x in (grant,charge) if x is not None}
        if len(candidates)==1:
            out.update(phases=['q0' if used in candidates else q],reason=(
                'both' if grant and charge else 'grant' if grant else 'posted'))
        else:
            out['reason']='conflict' if candidates else 'unresolved'
    except ERRORS:
        pass
    return out


def envelope(payload, method):
    return dict(scope=payload['scope'],lab=predict(payload,method,exercise=True),
                public=predict(payload,method))
