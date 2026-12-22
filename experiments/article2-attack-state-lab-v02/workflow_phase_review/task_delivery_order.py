"""Filter a task order before emitting facts for TaskPhaseObserver.

A different destination suppresses the order as a justification of this
delivery. It never creates an incident. The caller supplies one immutable
ledger snapshot per execution, a receiver-verified object identity and
one monotonic clock. For mutable orders re-read the authority at use.
"""
from .evaluate import names, natural, require


def applicable(record, scope, target, start, tick):
    """Return sanitized lineage orders and the applicable expiry for both arms."""
    empty = ([],[],None)
    try:
        require(type(record) is dict and set(record)=={
            'scope','ticket','target','approved','available','end'},'order fields')
        require(type(scope) is list and len(scope)==7 and names(scope[:4]+scope[5:])
                and natural(scope[4]) and scope[4]>0,'execution scope')
        require(type(record['scope']) is list and record['scope']==scope and
                type(record['scope'][4]) is int and
                names([record['ticket'],scope[5]]) and names([target])
                and names([record['target']]),'foreign mandate')
        a,r,e = (record[k] for k in ('approved','available','end'))
        require(all(map(natural,(a,r,e,start,tick))) and a<=start<tick<e and a<=r<tick,
                'expired or not yet available')
        authorized = [dict(root=scope[5],ticket=record['ticket'],approved_ns=a)]
        return authorized,authorized if target==record['target'] else [],e
    except (KeyError,ValueError,TypeError):
        return empty
