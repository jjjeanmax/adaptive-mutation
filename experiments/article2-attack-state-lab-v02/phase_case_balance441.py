"""Map observations to the same nested keys as GUIDE 420 frequency."""
from phase_case_specificity_fit420 import bucket


def profile(alert, state):
    category, detector, pair, base, *_ = alert.keys()
    if not category:
        return ()
    if not pair:
        return (category,)
    keys = (category,detector)
    if base is None:
        return keys
    keys += (alert.profile,)
    if state is None:
        return keys
    if type(state) is not tuple or len(state)!=4 or any(type(v) is not int or v<0 for v in state):
        raise ValueError('invalid counts')
    n,a,d,x = state
    if x>min(a,d) or a+d-x>n:
        raise ValueError('inconsistent counts')
    return keys+((a>0,d>0,x>0),tuple(map(bucket,state)))
