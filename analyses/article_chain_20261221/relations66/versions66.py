"""Passive response history within one immutable attempt and policy revision.

An archive timestamp measures a prior local receipt, never execution time of this code.
No timestamp extends the validity of a response. No control actions are authorized.
"""
from run66 import Observer
from workflow_phase_review.task_properties import ALL, answer
from workflow_phase_review.task_continuation import names, observed, eligible, require


class History:
    def __init__(self, attempt, cut):
        require(names(attempt,7) and type(cut) is int and cut>=0)
        self.attempt=tuple(attempt)
        self.cut=cut
        self.last=None
        self.since=None
        self.stopped=False

    def close(self):
        self.stopped=True
        self.since=None
        self.last=None

    def push(self, attempt, at, result):
        try:
            require(not self.stopped and names(attempt,7) and tuple(attempt)==self.attempt)
            require(type(at) is int and at>self.cut and (self.last is None or at>self.last[0]))
            require(type(result) is dict and result.keys()=={'phases','reason','automatic_defender_action_authorized'}
                    and result['automatic_defender_action_authorized'] is False
                    and result['reason'] in ('compatible','uncertain_assignment','unknown_authority'))
            p=result['phases']
            require(type(p) is list and p and p==[q for q in ALL if q in p])
            state=(tuple(p),result['reason'])
            if self.last is None or self.last[1]!=state:
                self.since=at
            self.last=(at,state)
            return dict(first_unchanged=self.since,last_received=at,
                        **answer(state[0],state[1]))
        except (ValueError,TypeError,KeyError):
            self.close()
            return dict(first_unchanged=None,last_received=None,**answer(reason='invalid'))


class FailureAware:
    """Retrospective exercise sensitivities. The trust premise is fixed before input."""
    def __init__(self, snapshot, grant, *, exercise=False, at_most_one=False):
        self.base=Observer(snapshot,grant,exercise=exercise)
        self.options=set(ALL)
        if self.base.invalid or at_most_one is not True:
            return
        try:
            # At least one of the two domains (document pair or grant) is correct.
            # Possible assignments are the union, even if a document and grant agree.
            index=observed(snapshot)
            ids=snapshot['accounts']
            target=snapshot['request']['destination']
            named=eligible(index,'strict')
            require(named and len(named)==1 and type(grant) is dict
                    and grant.keys()=={'attempt','version','allowed','received'}
                    and grant['attempt']==snapshot['attempt'] and type(grant['version']) is int
                    and grant['version']==max(index['notice'])
                    and type(grant['received']) is int and 0<=grant['received']<snapshot['cut']
                    and names(grant['allowed'],2) and set(grant['allowed']) <= set(ids))
            if target not in named.union(grant['allowed']):
                self.options.discard('q0')
        except (ValueError,TypeError,KeyError):
            pass

    def accept(self,msg,receipt):
        self.base.accept(msg,receipt)

    def decide(self):
        if not self.base.exercise:
            return answer()
        if self.base.invalid:
            return answer(reason='invalid')
        work=set(ALL[1:])
        for candidates in self.base.groups.values():
            work.intersection_update(candidates)
        if not work:
            return answer(reason='inconsistent_work')
        return answer(self.options & (work | {'q0'}),'unknown_authority')
