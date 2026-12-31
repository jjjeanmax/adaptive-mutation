"""Evaluate the physically recorded consumer arrivals only after sealing."""
from collections import Counter, defaultdict
from statistics import median


def need(v):
    if not v:
        raise ValueError('bad pairing or outcome')


def assess(rows):
    from phase_initiative import ARMS
    group = defaultdict(Counter)
    times = defaultdict(list)
    kinds = {'reconcile':('q0', ((37,), None, None)),
             'expand':('q3', ((0,), (37,), None)),
             'store':('q5', ((0,), None, (37,)))}
    checked = set()
    for b,c,busy,view,jump,truth,offset,pairs in rows:
        key = (b,c,busy,truth)
        need(key not in checked and view.history.count(-1)==c)
        checked.add(key)
        need(len(view.anchors)==8 and all(a.sent<=a.seen-offset<=a.replied-offset<=a.received
                                        for a in view.anchors))
        need(truth==(-1 if view.demand < view.offer-offset else 1))
        need(view.offer-offset != view.demand)
        work = 'busy' if busy else 'fast'
        previous = None
        need(sorted(p[0] for p in pairs)==['q0','q3','q5'])
        for assigned,control,run in pairs:
            s,a,before,processing,end,ck,outcome,tables,packet = run
            cs,ca,cb,cp,ce = control[:5]
            need(control[-1] is None and control[5:8]==run[5:8])
            need(ck==(sum(i % 251 for i in range(4096)) if busy else 0))
            need(outcome[1:]==(7,37))
            q, state = kinds[outcome[0]]
            need(state==tables and q==assigned)
            start,estimates,posted,arrived = packet
            need(s<=a<=before<=processing<=end and cs<=ca<=cb<=cp<=ce)
            need(a<=start<=posted<=arrived and len(estimates)==len(ARMS))
            need(previous is None or previous==estimates)
            previous = estimates
            # All timing checks use the measured arrival at the consuming thread.
            own = arrived < min(end, a+250000000, before)
            early = arrived < min(end, a+250000000, processing)
            strict = own and arrived-a < cb-ca and arrived-s < cb-cs
            for k,v in [('from_accept',arrived-a), ('from_dispatch',arrived-s),
                        ('control_accept',cb-ca),('control_dispatch',cb-cs),
                        ('to_read',before-a),('to_processing',processing-a),
                        ('observer',posted-start),('arrives_after_send',arrived-posted)]:
                times[work+'/'+k].append(v)
            for name,est in zip(ARMS,estimates,strict=True):
                need(est.automatic_defender_action_authorized is False)
                need(est.direction in (-1,0,1))
                need(est.phases in (('q0',),('q3','q5'),('q0','q3','q5')))
                exact = est.phases==(q,)
                excluded = q not in est.phases
                order = est.direction == truth
                group[f'work/{work}/{q}/{name}'].update(
                    n=1, correct=int(exact), excluded=int(excluded),
                    uncertain=int(not exact and not excluded), own=int(own and exact),
                    strict=int(strict and exact), delivery=int(strict),
                    processing=int(early and exact), ordered=int(order),
                    wrong_order=int(est.direction == -truth),
                    unknown_order=int(not est.direction), timely_order=int(strict and order))
    need(checked=={(b,c,h,i) for b in range(12) for c in (2,4,6)
                   for h in (False,True) for i in (-1,1)})
    return dict(groups=dict(group),timing_ns={k:dict(n=len(v),median=median(v),
                p95=sorted(v)[(95*len(v)+99)//100-1],maximum=max(v)) for k,v in times.items()})
