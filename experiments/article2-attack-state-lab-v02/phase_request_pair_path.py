"""Two visible reads in a fresh authenticated task. No defensive actuation.

The caller vouches for complete ordered inputs and the identity of the
unchanged line. The two masks are compiled from the full model at startup.
Order evidence remains a separate diagnostic and requires a fresh check.
"""
from phase_request_first_read import Match, Previous
from phase_request_history import ALL, LIMIT, key
from phase_request_once import valid

OPEN = (ALL,)*4


class ReadPair:
    def __init__(self,masks,consumer):
        if (type(masks) is not tuple or len(masks)!=2 or not key(consumer)
                or any(type(m) is not int or not 1<=m<=ALL for m in masks)):
            raise ValueError('bad table')
        self.masks = masks
        self.consumer = consumer
        self.first = self.when = self.done = self.kind = None
        self.retired = False

    def begin(self,w,tick,order,*,complete):
        if self.retired:
            return OPEN
        self.retired = True
        if complete is not True or not valid(w) or type(tick) is not int or tick<0:
            return OPEN
        if self.first is None:
            self.first,self.when = w,tick
            self.retired = False
            return (self.masks[0],)*4
        prior = self.first
        if (self.done is None or self.done>=tick or tick-self.when>LIMIT
                or w[:3]!=prior[:3] or w.request==prior.request or w.service==prior.service):
            return OPEN
        match = Match(w[:3],w.session,prior.request,w.request,
                      (prior.service,w.service),self.consumer)
        return Previous(match,self.kind).alternatives(self.masks[1],tick,order,trusted=True)

    def close_first(self,w,tick,code,description,*,verified):
        if (self.retired or self.first is None or self.done is not None
                or verified is not True or not valid(w) or w!=self.first
                or type(tick) is not int or tick<self.when
                or type(code) is not int or code!=200):
            self.retired = True
            return False
        self.done = tick
        self.kind = description if type(description) is bool else None
        return True


def at_use(first,w,opened,received,at,values,order,consumer,*,current):
    """Check the order again at consumption. Lack of a live record cannot imply q0."""
    if (current is not True or not valid(w) or not valid(first)
            or w[:3]!=first[:3] or first.request==w.request
            or any(type(x) is not int for x in (opened,received,at))
            or not 0<=opened<=received<=at<opened+LIMIT
            or type(values) is not tuple or len(values)!=4
            or values!=(3,2,2,1) or any(type(x) is not int for x in values)):
        return ALL
    match = Match(w[:3],w.session,first.request,w.request,
                  (first.service,w.service),consumer)
    if not match.covered(order,opened,trusted=True) or not match.covered(order,at,trusted=True):
        return ALL
    return 1
