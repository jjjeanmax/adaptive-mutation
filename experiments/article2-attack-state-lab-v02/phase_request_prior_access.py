"""Passive two-line phase estimates with a past-service evidence requirement.

One instance per ordered stream. A prior completed open on a service is
evidence of historical access only. No privileges or intent follow from it.
The previous phase set stays untouched if support is insufficient.
"""
from phase_request_supported_continuation import SupportedContinuation
from phase_request_handler_history import OPEN, UNKNOWN, COUNT
from phase_request_two_lines import ALL

NAMES = ('fixed','combined','every','any','no_new_q3','after')
POST_ACCESS, CROSS, COLLECTION = 8, 16, 32


def witnessed(history, service):
    """Check latest opening per service. Earlier evidence expires on a gap.

    service=None allows a positive observation on any service. Unavailable
    operation types form a conservative barrier. Status 1 means prior 2xx.
    """
    seen = set()
    for verb,status,key in reversed(history):
        site,kind = divmod(key,COUNT)
        if kind == UNKNOWN:
            break
        if kind != OPEN or (service is not None and site != service) or site in seen:
            continue
        if verb == 1 and status == 1:
            return True
        seen.add(site)
    return False


def supported(paths, service):
    """Universal vs existential over free lines, universal over past states."""
    groups = {}
    for state,_,history in paths:
        groups.setdefault(state,[]).append(witnessed(history,service))
    return (bool(groups) and all(all(v) for v in groups.values()),
            bool(groups) and all(any(v) for v in groups.values()))


def condition(base, proposal, paths, service):
    if (type(base) is not int or type(proposal) is not int or
            not 1<=base<=ALL or not 1<=proposal<=ALL or
            (proposal!=base and (proposal.bit_count()!=1 or proposal&base!=proposal))):
        return (ALL,)*len(NAMES)
    if base==proposal:
        return (base,)*len(NAMES)
    every = some = suppress = after = proposal
    if proposal==POST_ACCESS:
        strict,weak = supported(paths,service)
        every = after = proposal if strict else base
        some = proposal if weak else base
        suppress = base
    elif proposal in (CROSS,COLLECTION) and not supported(paths,None)[0]:
        after = base
    return base,proposal,every,some,suppress,after


class PriorAccess(SupportedContinuation):
    """The main estimator restricts only *new* q3 refinements."""
    def compare_at(self,at,method,service,kind):
        base,_,_,proposal,_ = super().compare_at(at,method,service,kind)
        if self.tracker.open is None:
            return (ALL,)*len(NAMES)
        return condition(base,proposal,self.tracker.open[2],service)

    def begin(self,at,method,service,kind):
        out = self.compare_at(at,method,service,kind)
        return out[2],out[0]
