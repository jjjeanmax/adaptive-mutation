"""Produce all request-conditional alternatives before a request is known."""
from phase_lane_context import Context
from phase_lane_links import UNKNOWN, check

CUTOFF=8564


def predict(model, x):
    if x is None:
        return UNKNOWN,0
    decision=model.score(x,'observed')
    confidence=round(10000*max(decision.probabilities))
    code=decision.possible[0] if len(decision.possible)==1 and confidence>=CUTOFF else UNKNOWN
    return code,confidence


class Forecast:
    """One per two stable opaque aliases; replace on any change of binding."""
    def __init__(self, base, history, conditional):
        self.ctx=Context()
        self.models=(base,history,conditional)
        self.valid=True

    def update(self, cut, http, clients, available=True):
        check(self.valid)
        self.valid=False
        prior,current=self.ctx.update(cut,http,clients,available)
        base,history,conditional=self.models
        result=[predict(base,x[1] if x is not None else None) for x in prior]
        result.extend(predict(history,x) for x in current)
        result.extend(predict(conditional,x+[method] if x is not None else None)
                      for x in current for method in (0,1))
        self.valid=True
        return tuple(zip(*result,strict=True))
