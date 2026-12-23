"""Passive estimation for the paired two-account exercise. No actions are issued."""
from .task_quota import ALL, ERRORS, bound, names, natural, pending, require, valid_key
from .task_local_debit import estimate_local

ARMS = ('ledger', 'reconstruction', 'dispute')


def _valid_scope(s):
    return (type(s) is dict and set(s)=={'key','nonce','resource','accounts'}
            and valid_key(s['key']) and names(s['accounts']) and len(s['accounts'])==2
            and names([*s['accounts'],s['resource'],s['nonce'],*s['key'][:4],s['key'][5]]))


def _funding(s, proposal, debit, dispute):
    account=s['accounts']
    b, publication=proposal['budget'], proposal['order']
    view=(bound(b,s,{'account','limit','spent','price'}) and b['account']==account[1]
          and all(natural(b[k]) for k in ('limit','price','spent'))
          and 0<b['price']<=b['limit'] and b['spent']<=b['limit'])
    owner=(publication['owner'] if bound(publication,s,{'owner'})
           and publication['owner'] in account else None)
    if debit is None:
        if dispute and (not view or owner!=account[int(b['spent']+b['price']<=b['limit'])]):
            return None
        return owner
    require(bound(debit,s,{'account','before','after','cost'}) and debit['account']==account[1]
            and all(natural(debit[k]) for k in ('before','after','cost'))
            and debit['cost']>0 and debit['after']-debit['before'] in (0,debit['cost']), 'posting')
    paid=account[int(debit['after']>debit['before'])]
    if not view:
        return paid if not dispute or owner==paid else None
    require(debit['cost']==b['price'],'price')
    calculated=account[int(debit['before']+debit['cost']<=b['limit'])]
    return calculated if not dispute or paid==calculated else None


def predict(payload, method, *, exercise=False):
    """The owner table, scenario and stage of execution are never valid inputs."""
    out=dict(phases=list(ALL),reason='outside_exercise',automatic_defender_action_authorized=False)
    if exercise is not True:
        return out
    if method=='ledger':
        return estimate_local(payload,'ledger',exercise=True)
    out['reason']='unverified'
    try:
        require(method in ARMS and type(payload) is dict
                and set(payload)=={'proposal','live','debit'}, 'payload')
        proposal, live=payload['proposal'],payload['live']
        require(type(proposal) is dict and set(proposal)=={'scope','intent','queue','budget','order'},
                'proposal')
        s=proposal['scope']
        require(_valid_scope(s), 'scope')
        dispute=method=='dispute'
        first=proposal['intent']
        agreed=(first is not None and first==proposal['queue'])
        if agreed:
            pending(s,first)
        if bound(live,s,{'request','revision'}):
            require(natural(live['revision']) and live['revision']>0, 'version')
            request=live['request']
            if request is None:
                out['reason']='withdrawn'
                return out
            original=live['revision']==1
        else:
            require(not dispute and agreed,'no_bound_queue')
            request=first
            original=True
        q=pending(s,request)
        target=request['destination']
        if original and agreed and first['destination']!=target:
            if dispute:
                out.update(phases=['q0',q],reason='destination_conflict')
                return out
            target=first['destination']
        owner=_funding(s,proposal,payload['debit'],dispute)
        if owner is None:
            out.update(phases=['q0',q],reason='owner_unresolved')
        else:
            out.update(phases=['q0' if owner==target else q],reason=method)
    except ERRORS:
        pass
    return out


def envelope_for(payload, method):
    """Attach the actual supporting request, including a reconstructed destination."""
    from copy import deepcopy
    proposal=payload['proposal']
    scope=proposal['scope']
    result=predict(payload,method,exercise=True)
    live=deepcopy(payload['live'])
    if method=='reconstruction' and len(result['phases'])==1:
        if not bound(live,scope,{'request','revision'}):
            # No known revision. A prediction from the initial copies is not eligible.
            live=None
        elif (live['revision']==1 and proposal['intent'] is not None
              and proposal['intent']==proposal['queue']):
            live['request']['destination']=proposal['intent']['destination']
    return dict(scope=scope,seen=live,lab=result,public=predict(payload,method))


def evaluate_at_pickup(scope, current, envelope):
    """Only describes eligibility at the executor. Does not execute a decision."""
    out=dict(version=False, exact=False)
    try:
        require(_valid_scope(scope) and type(envelope) is dict and set(envelope)=={'scope','seen','lab','public'}
                and envelope['scope']==scope and _valid_scope(envelope['scope']), 'scope')
        seen=envelope['seen']
        for document in (current,seen):
            require(bound(document,scope,{'request','revision'}) and natural(document['revision'])
                    and document['revision']>0, 'message')
            pending(scope,document['request'])
        phases=envelope['lab']['phases']
        require(type(phases) is list and len(phases)==1 and phases[0] in ALL and
                current['revision']==seen['revision'], 'version')
        out.update(version=True,exact=current['request']==seen['request'])
    except ERRORS:
        pass
    return out
