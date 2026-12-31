"""Separate operational outcome prior; contains no attack or phase outcomes."""
from typing import NamedTuple


class Probability(NamedTuple):
    completed_only: float
    overall: float
    kind: float
    recipient: float
    both: float


def _check(node, automatic):
    if type(node) is not str or not node.strip() or type(automatic) is not bool:
        raise ValueError("verified recipient and actual query type required")


class OutcomePrior:
    """Learn only after an outcome independently identified as final."""
    def __init__(self):
        self._data = {}

    def closed(self, node, automatic, rejected):
        _check(node, automatic)
        if type(rejected) is not bool:
            raise ValueError("use only confirmed outcomes")
        for key in ((), (node,), (automatic,), (node,automatic)):
            counter = self._data.setdefault(key,[0,0])
            counter[0] += int(rejected)
            counter[1] += 1

    def _smooth(self, key, parent):
        k, n = self._data.get(key,(0,0))
        return (k+20*parent)/(n+20) if n else parent

    def predict(self, node, automatic):
        _check(node,automatic)
        k,n = self._data.get((),(0,0))
        p = (k+1)/(n+2)
        q = self._smooth((automatic,),p)
        return Probability(0.0,p,q,self._smooth((node,),p),self._smooth((node,automatic),q))
