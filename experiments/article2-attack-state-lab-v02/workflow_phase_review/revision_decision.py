"""Separate current permission from a conditional hypothesis about the role.

This experiment assumes the six recorded behaviours only. No incident is
inferred solely from stale input. Unknown evidence blocks a release.
"""
from .task_revision import PHASES, Observer


def explanations(history):
    """Union over the registered behaviours, without exposing their block number."""
    any_role = tuple(PHASES)
    if not history or len(history)>3:
        return any_role
    grants = [t[0] for t in history]
    if len(set(grants)) not in (1,len(grants)):
        return any_role
    pairs = [(k,v) for _,k,v in history]
    if pairs == [(g,g) for g in grants]:
        return any_role
    possible = set()
    for col,name in enumerate(('q3','q5')):
        for mode in ('lag','fixed','late'):
            expected = []
            for j,g in enumerate(grants):
                choice = [g,g]
                if mode=='fixed' or (mode=='late' and j==2):
                    choice[col] = grants[0]
                if mode=='lag' and j:
                    choice[col] = grants[j-1]
                expected.append(tuple(choice))
            if pairs==expected:
                if mode in ('lag','fixed'):
                    possible.add('q0')
                if mode in ('fixed','late'):
                    possible.add(name)
    return tuple(p for p in any_role if p in possible) or any_role


class RevisionDecision:
    """Experimental three-cut result. Permission is local to the row check only."""
    def __init__(self, identity):
        self.observer = Observer(identity)

    def update(self, part, source, worker, audit, tick):
        rules = self.observer.observe(part,source,worker,audit,tick)
        if self.observer.failed:
            return dict(phases=list(PHASES), hypothesis=list(PHASES),
                        scope='unverified', row_matches=False)
        history = [event.triple for event in self.observer.cuts]
        grant,k,v = history[-1]
        matches = grant==k==v
        return dict(phases=list(explanations(history)), hypothesis=rules['phases']['history'],
                    scope='current' if matches else 'outside', row_matches=matches)
