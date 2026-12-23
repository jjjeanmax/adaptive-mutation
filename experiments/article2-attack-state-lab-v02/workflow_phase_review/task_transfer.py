"""Passive two-source comparison. No inference of malicious intent from a posting."""
from .evaluate import names, natural, require
from .task_pool import ALL, valid_key
from .task_live_object import mechanism

METHODS = ('initial','sender','both')
FIELDS = {'key','accounts','resource','part','nonce'}
ERRORS = (KeyError, ValueError, TypeError, IndexError, AttributeError)


def mandate(scope, document, source):
    require(type(document) is dict and set(document)=={'scope','source','journal'}
            and document['source']==source and document['scope']==scope, 'binding')
    s = document['scope']
    require(valid_key(s['key']) and type(s['part']) is int, 'coordinates')
    rows = document['journal']
    require(type(rows) is list and (len(rows)==1 or (s['part']==2 and len(rows)==3))
            and all(type(r) is list and len(r)==3 and type(r[0]) is int for r in rows),
            'journal')
    first = rows[0][2]
    require(rows[0]==[1,'open',first] and first in s['accounts'], 'opening')
    if len(rows)==1:
        return first, first
    second = rows[1][2]
    require(rows[1]==[2,'propose',second] and second in s['accounts'] and second!=first
            and rows[2] in ([3,'cancel',second],[3,'accept',second]), 'change')
    return first, second if rows[2][1]=='accept' else first


def observe(message, *, exercise=False):
    """The research switch can only be set by the caller, never by the message."""
    estimates = {name:list(ALL) for name in METHODS}
    answer = dict(answers=estimates, automatic_defender_action_authorized=False,
                  reason='invalid_or_missing_work')
    try:
        require(type(message) is dict and set(message)=={
            'scope','work','posting','sender','receiver'}, 'envelope')
        s, op = message['scope'], message['work']
        require(type(s) is dict and set(s)==FIELDS and valid_key(s['key'])
                and type(s['part']) is int and s['part'] in (1,2)
                and names(s['accounts']) and len(s['accounts'])==2
                and names([*s['accounts'],s['resource'],s['nonce'],*s['key'][:4],s['key'][5]]),
                'key')
        tx = s['key'][3]
        q = mechanism(tx,op)
        require(q in ALL[1:] and op['page'][0]==s['resource']
                and (op['field']!='channel' or op['channel']==tx), 'work')
        for method in METHODS:
            estimates[method] = ['q0',q]
        answer['reason'] = 'purpose_not_established'
        if exercise is not True:
            return answer
        posting = message['posting']
        require(type(posting) is dict and set(posting)=={'scope','delta','product'}
                and posting['scope']==s and valid_key(posting['scope']['key'])
                and type(posting['scope']['part']) is int
                and posting['product']==op['product']
                and all(type(a)==type(b) for a,b in zip(posting['product'],op['product'])),
                'posting')
        delta = posting['delta']
        require(delta in ([0,1],[1,0]) and all(natural(x) for x in delta), 'amount')
        used = s['accounts'][delta.index(1)]
        answer['reason'] = 'sender_not_verified'
        first, current = mandate(s,message['sender'],'sender')
        estimates['initial'] = ['q0' if first==used else q]
        estimates['sender'] = ['q0' if current==used else q]
        answer['reason'] = 'receiver_not_verified'
        mandate(s,message['receiver'],'receiver')
        require(message['sender']['journal']==message['receiver']['journal'], 'divergent_heads')
        estimates['both'] = list(estimates['sender'])
        answer['reason'] = 'laboratory_agreement'
    except ERRORS:
        pass
    return answer
