"""Post hoc empirical limits for a deterministic function of one 428B Need.

No model is fitted. The construction uses only the protocol's symmetries
and the trigger counts already verified for each condition. No clocks,
case labels, actor identifiers, order or response data enter the features.
"""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from audit428b import load,check


def frontier(classes):
    # For each identical input we can either abstain or predict its majority.
    best = {0:0}
    for size,positive in classes:
        check(0<=positive<=size)
        minor = min(positive,size-positive)
        updated = best.copy()
        for errors,hits in best.items():
            updated[errors+minor] = max(updated.get(errors+minor,0),hits+size-minor)
        best = updated
    return best


def verify():
    a,_=load()
    row=lambda name:a['local/'+name]
    n=row('all')['n']
    k=n//24
    check(n==576 and k==24)
    regular=('base','repeat','neighbour','dual')
    for name in regular:
        check(row(name)['applied']==k and row(name)['correct']==2*k)
    check(row('late_transfer')['applied']==k and row('late_transfer')['error']==2*k)
    for name in ('contested','incomplete'):
        check(row(name)['correct']==row(name)['error']==row(name)['applied']==k)
    others=('cancel','changed','continuation','split','current')
    for name in others:
        check(row(name)['correct']==2*k)
    # "local has the only claim" vs "other has the only claim": 4:1.
    # In a contest both callers see exactly the same Need. Masking the
    # competing claim still gives the same view to both callers.
    # Remaining views are pure. Pooling them changes neither endpoint.
    classes=[(5*k,4*k),(5*k,k),(2*k,k),(2*k,k)]
    classes.extend((row(name)['n'],row(name)['applied']) for name in others
                   if name!='continuation')
    classes.extend([(k,0),(k,k)])
    check(sum(v for v,y in classes)==n and sum(y for v,y in classes)==row('all')['applied'])
    best=frontier(classes)
    check(max(best.values())==row('all')['correct'])
    # Evaluate a separate upper bound at fixed issue times.
    uniform=sum(row(name)['window'] for name in regular)
    flipped=row('late_transfer')['window']
    # Direct says yes for both orientations whenever any cell is stale.
    # In the regular cases its strict hits count the local-only orientation.
    # After transfer they count the opposite orientation.
    yes=sum(a['direct/'+name]['strict'] for name in regular)
    after=a['direct/late_transfer']['strict']
    check(all(a['direct/'+name]['correct']==k for name in (*regular,'late_transfer')))
    check(yes>flipped-after and uniform-yes>after)
    mixed=sum(max(row(name)['strict'],row(name)['strict_error'])
              for name in ('contested','incomplete'))
    fixed=sum(row(name)['window'] for name in others)
    check(fixed+uniform+mixed>=row('all')['strict'])
    return dict(n=n,exact_without_time=max(best.values()),at_zero_errors=best[0],
                at_five_percent=max(v for e,v in best.items() if 20*e<=n),
                fixed_window_max=uniform+mixed+fixed)


if __name__=='__main__':
    print(verify())
