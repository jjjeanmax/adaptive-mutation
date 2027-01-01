"""Only narrow a set. No tuning on the test sequence, no assumed lane order."""
from phase_joint_history438 import JointEstimate, choices, snapshot
from phase_line_family413 import variants

ARMS = ('agree', 'corroborated', 'single', 'cascade', 'guard')


def narrow(original, support):
    """Refine the only chosen lane, keeping an already possible routine phase."""
    if all(original) or not any(original):
        return original
    lane = int(bool(original[1]))
    a, b = original[lane], support[lane]
    if (b.bit_count() != 1 or not (a & b)
            or (a & 1 and not (b & 1))):
        return original
    return (0,b) if lane else (b,0)


def corroborate(agree, fixed, proposal):
    """Never infer agreement from a tie, or turn a pre-existing choice around."""
    if (not all(agree) or all(fixed) or fixed != proposal or not any(fixed)
            or any(t and t != a for t,a in zip(fixed,agree,strict=True))
            or ((agree[0]|agree[1]) & 1 and not (fixed[0]|fixed[1]) & 1)):
        return agree
    return fixed


class Corroborated(JointEstimate):
    def compare(self, t, method, op):
        a = self.base.issue_at(t, method, op)
        fixed,_,agree,_ = variants(a.joint,a.local,self.base.proposals[0],self.base.profiles)
        view = snapshot(self.recent, t, method, op)
        prior = choices(agree,view,self.rules)
        line = corroborate(agree, fixed, prior[2])
        return view, prior, (agree, line, narrow(agree,view.masks),
                             narrow(line,view.masks), prior[4])

    def issue_at(self, t, method, op):
        view,_,current = self.compare(t, method, op)
        return view,current
