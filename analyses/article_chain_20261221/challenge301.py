"""Control on the first read following delegation. No incident labels here."""
from collections import Counter
import json
import capture301c as u


def projections(stream):
    yield "full", stream
    at,q,seen,notice,change,batch = stream[6]
    result,witness,size,source = stream[7]
    assert q.token == "3" and result.status == 401 and witness is False
    # Deliver the pending confirmation of B with the next observed A call.
    # Preserve the time, key and token of every surviving request.
    new_at,new_q,_,n,c,_ = stream[8]
    yield "missing", stream[:6]+[(new_at,new_q,seen,n,c,batch)]+stream[9:]
    yield "hidden", stream[:6]+[
        (at,q._replace(kind=0),seen,notice,change,batch),
        (result._replace(status=None),witness,size,source)]+stream[8:]


def challenge():
    counts = Counter()
    table = json.loads(u.c.MODEL.read_bytes())['tables']['kind']
    setup = u.cap.base.f.model()
    for name,meta,st,sub,_ in u.parent.extra():
        prefix,_,step,order = meta
        if prefix != 'TOHJ':
            continue
        for variant,stream in projections(st):
            base = list(u.c.b.issued(iter(stream),setup))
            v = list(u.answers(iter(stream),iter(base),sub,table))[-7:][order.index('A')]
            linked = bool(v.signal & 1)
            counts[variant,'n'] += 1
            counts[variant,'signal'] += linked
            counts[variant,'lost_actual_q3_option'] += bool(v.previous&8 and not (v.fixed_second&8))
            # Counterfactual input to the decision function, fixed at {q3}.
            # The same observation may in principle have two purposes.
            diag = u.rule.decide(8,linked,False)
            assert diag.wide_second & 8
            counts[variant,'fixed_loses_q3_if_prior_q3'] += not (diag.fixed_second & 8)
            counts[variant,'uncertain_if_prior_q3'] += diag.wide_second == 9
            assert v.wide_second | v.previous == v.wide_second
    for v in ('full','missing','hidden'):
        assert counts[v,'n'] == 225
        assert counts[v,'signal'] == (0 if v=='full' else 225)
        print(v,{k:n for (variant,k),n in counts.items() if variant==v})


if __name__ == '__main__':
    challenge()
