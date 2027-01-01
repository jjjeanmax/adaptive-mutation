"""Online evidence about dependence on a service-side ordering.

The behavioural hypotheses are not incident labels. A caller must justify a
mapping to phases separately. Missing observations contribute unit weight.
"""
from math import log


class OrderEvidence:
    # Likelihood ratio of p=1/2 to p=9/10 for a binary "picked first".
    # Logs retain precision without overflow over long histories.
    low=log(.5/.9)
    high=log(.5/.1)
    limit=log(20.)

    def __init__(self):
        self.score=0.
        self.used=0

    def observe(self,first):
        if first is None:
            return self.read()
        if type(first) is not bool:
            raise ValueError('expected first-place indicator or missing record')
        self.used+=1
        self.score+=self.low if first else self.high
        return self.read()

    def read(self):
        if self.score>=self.limit:
            return 'independent'
        if self.score<=-self.limit:
            return 'follows'
        return 'unresolved'


def phase_proxy(result):
    """Deliberately conditional proxy for the two-role experiment only."""
    return {'follows':1,'independent':32,'unresolved':33}[result]
