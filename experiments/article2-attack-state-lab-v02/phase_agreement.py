"""Passive two-window decision rule, retaining the original probability vector."""
from state_estimator import StateDecision
from phase_pace import PaceStream


class Agreement:
    def __init__(self, *, support, age_ms):
        if support not in (.5,.6,.7,.8,.9) or age_ms not in (50,100,150,200):
            raise ValueError('unsupported setting')
        self.support = support
        self.age_ms = age_ms
        self.prior = {}

    def close(self, scope):
        self.prior.pop(scope,None)

    def update(self,scope,raw,age):
        last = self.prior.pop(scope,None)
        if raw.reason not in ('supported','uncertain'):
            return raw
        p = raw.probabilities
        leader = max(range(6),key=p.__getitem__)
        strong = p[leader]>.5 and p[leader]>=self.support
        if strong:
            self.prior[scope] = leader
        if age is None or age>self.age_ms*1_000_000:
            return StateDecision(p,tuple(range(6)),'old_observation')
        if raw.reason=='supported':
            return raw
        if strong and last==leader:
            return StateDecision(p,(leader,),'consecutive')
        return raw


class AgreementEstimator:
    def __init__(self,head,config):
        self.model,settings = head
        self.state = PaceStream(**settings)
        self.rule = Agreement(**config)

    def estimate(self,scope,end,events,sources):
        batch = list(events)
        features,status = self.state.cut(scope,end,batch,sources)
        raw = self.model.score(features,status)
        age = round((end-batch[-1][0])*1.e9) if batch else None
        return self.rule.update(scope,raw,age)

    def close(self,scope):
        self.state.close(scope)
        self.rule.close(scope)
