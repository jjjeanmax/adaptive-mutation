"""Local read of the scheduled invocation before its SQL handler executes."""
from .task_quota import ALL, ERRORS, bound, estimate, natural, names, pending, require, valid_key

ARMS = ('queued','ledger','dispatch')


def estimate_local(payload, arm, *, exercise=False):
    """Output never authorizes intervention. Analyst must explicitly select the exercise."""
    out=dict(phases=list(ALL), reason='out_of_scope', automatic_defender_action_authorized=False)
    if exercise is not True:
        return out
    out['reason']='unverified'
    try:
        require(type(payload) is dict and set(payload)=={'proposal','live','debit'}, 'payload')
        m=payload['proposal']
        if arm=='queued':
            old=estimate(m,exercise=True)
            out.update(phases=old['answers']['queued'], reason=old['reason'])
            return out
        s=m['scope']
        require(type(s) is dict and set(s)=={'key','nonce','resource','accounts'}
                and valid_key(s['key']) and names(s['accounts']) and len(s['accounts'])==2
                and names([*s['accounts'],s['resource'],s['nonce'],*s['key'][:4],s['key'][5]]),
                'coordinates')
        live=payload['live']
        require(bound(live,s,{'revision','request'}) and natural(live['revision'])
                and live['revision']>0, 'binding')
        req=live['request']
        if req is None:
            out['reason']='withdrawn'
            return out
        q=pending(s,req)
        if arm=='dispatch':
            d=m['order']
            require(bound(d,s,{'owner'}) and d['owner'] in s['accounts'], 'publication')
            account=d['owner']
        elif arm=='ledger':
            posting=payload['debit']
            if posting is None:
                amended=dict(m,intent=req,queue=req)
                fallback=estimate(amended,exercise=True)
                out.update(phases=fallback['answers']['consensus'],reason='fallback')
                return out
            require(bound(posting,s,{'account','before','after','cost'})
                    and posting['account']==s['accounts'][1]
                    and all(natural(posting[k]) for k in ('before','after','cost'))
                    and posting['cost']>0,'movement')
            amount=posting['after']-posting['before']
            require(amount in (0,posting['cost']), 'units')
            account=s['accounts'][int(amount>0)]
        else:
            return out
        out.update(phases=['q0' if req['destination']==account else q], reason=arm)
    except ERRORS:
        pass
    return out
