"""Exploratory guards for extending the choice of a line beyond observer 406.

No true phase, current role or time is passed to the rule. The guards limit
new assignment decisions only. A retained pair is not an authorization.
"""
from phase_line_marginals407 import Marginal


def guarded(joint, pick):
    if any(type(x) is not tuple or len(x) != 2 or not any(x) or
           any(type(mask) is not int or not 0 <= mask < 64 for mask in x)
           for x in (joint, pick)):
        raise ValueError('bad assignment')
    if not all(joint) or all(pick):
        return (pick,)*3
    if any(p and p != j for p, j in zip(pick, joint, strict=True)):
        raise ValueError('incompatible chosen mask')
    shared = joint[0] & joint[1]
    return (joint if shared & 1 else pick,
            joint if shared else pick,
            joint if (pick[0] | pick[1]) & 1 else pick)


class Cautious(Marginal):
    def issue_at(self, t, method, op):
        outputs, probabilities = super().issue_at(t, method, op)
        return outputs + guarded(outputs[2], outputs[4]), probabilities
