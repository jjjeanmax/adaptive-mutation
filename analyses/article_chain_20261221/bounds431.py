"""Post hoc upper bounds for reusing the measured deliveries, without raw logs."""
from collections import Counter
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify431 import read,check


def bounds(blocks,reference):
    result = []
    for q in range(6):
        label = f'/q{q}'
        totals = Counter()
        for b in blocks:
            c = b['counts']
            context = Counter(c[reference+label])
            ready = Counter(c.get('full/service'+label,{}))
            live = Counter(c['live'+label])
            # First call and strict match are the same in all three arms.
            # A context signal precedes the call or is received by ready.
            # Both contextual and live service times are at most ready.
            check(context['common']==live['common']==ready['common'],'mismatched controls')
            check(context['n']==live['n']==ready['n'],'different denominator')
            check(context['strict']==context['possible_strict'],'unsaturated context')
            covered = ready['possible_strict']
            ceiling = context['strict']
            check(covered<=ceiling<=context['common'],'context timing')
            check(covered<=live['possible_strict']<=live['instant']<=live['common'],'service timing')
            check(ready['strict']<=live['strict'],'service accuracy')
            room = context['common']-ceiling
            # Every strict service result at ready was also issued live with
            # the same mask. All those positions were already in context.
            extra = min(room,live['strict']-ready['strict'])
            possible = min(room,live['possible_strict']-covered)
            ideal = min(room,live['instant']-covered)
            check(0<=extra<=possible<=ideal,'upper bound')
            totals.update(n=live['n'],paired=live['common'],context=ceiling,
                          measured=ceiling+extra,perfect=ceiling+possible,
                          immediate=ceiling+ideal)
        result.append(totals)
    return result


if __name__=='__main__':
    _,blocks = read()
    for ref in ('context','context_loss'):
        per_phase = bounds(blocks,ref)
        for q,row in enumerate(per_phase):
            print(ref,q,dict(row))
        print(ref,'all',dict(sum(per_phase,Counter())))
