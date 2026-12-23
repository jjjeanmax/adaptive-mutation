"""Passive experiment with prior entitlements and a separately recorded hold."""
from .task_transfer import ERRORS, observe, names, require, natural, valid_key
from .task_transfer_history import compare


def account_pair(values):
    return values in ([0,1],[1,0]) and all(natural(x) for x in values)


def read_hold(scope, entry):
    require(type(entry) is dict and set(entry)=={'scope','before','after'}
            and entry['scope']==scope and valid_key(entry['scope']['key'])
            and type(entry['scope']['part']) is int
            and account_pair(entry['before']) and account_pair(entry['after']), 'hold')
    return entry['before'], entry['after']


def evaluate(first, second, *, exercise=False):
    """first and second contain only observations available to the guest."""
    m = second.get('message') if type(second) is dict else None
    public = observe(m)
    default = public['answers']['both']
    out = dict(answers={k:list(default) for k in ('both','retained','hold')},
               automatic_defender_action_authorized=False,reason='unconfirmed')
    try:
        require(exercise is True and type(second) is dict and set(second)=={'message','hold'},
                'lab only')
        current = observe(m,exercise=True)
        out['answers']['both'] = current['answers']['both']
        scope = m['scope']
        if scope['part']==1:
            out['answers']['retained'] = current['answers']['both']
            require(first is None and current['reason']=='laboratory_agreement', 'no original')
            start,end = read_hold(scope,second['hold'])
            require(start==end and scope['accounts'][end.index(1)]==m['sender']['journal'][0][2],
                    'opening mismatch')
            out['answers']['hold']=current['answers']['both']
            out['reason']='opened'
            return out
        require(type(first) is dict and set(first)=={'message','hold'}, 'missing first')
        retained = compare(first['message'],m,exercise=True)
        out['answers']['retained'] = retained['phases']
        origin = first['message']['scope']
        require(origin['part']==1 and evaluate(None,first,exercise=True)['reason']=='opened',
                'unverified opening')
        require(scope['part']==2 and dict(origin,part=2,nonce=scope['nonce'])==scope
                and names([origin['nonce'],scope['nonce']]), 'binding')
        check = observe(dict(m,sender=None,receiver=None),exercise=True)
        require(check['reason']=='sender_not_verified', 'work')
        try:
            before,after = read_hold(scope,second['hold'])
            require(before==first['hold']['after'],'wrong start')
        except ERRORS:
            if retained['reason']=='two_preserved':
                out['reason']='two_publications'
                out['answers']['hold']=retained['phases']
            return out
        out['answers']['hold']=['q0' if m['posting']['delta']==after else default[1]]
        out['reason']='observed_hold'
    except ERRORS:
        pass
    return out
