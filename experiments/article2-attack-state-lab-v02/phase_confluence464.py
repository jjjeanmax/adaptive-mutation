"""One-shot decisions over two queued arithmetic reports. No customer data."""
from dataclasses import dataclass

ROUTINE, COLLECT = 1, 32
PAIR = ROUTINE | COLLECT
RULES = ('open','deny','prior','chain','direct','queued','current','novel','phase','plain','safe')


@dataclass(frozen=True)
class Job:
    to: int
    revision: int
    cancelled: bool = False

    def __post_init__(self):
        if type(self.to) is not int or type(self.revision) is not int or type(self.cancelled) is not bool:
            raise ValueError('bad assignment')


def joint(pair):
    first,second = pair
    if first is None or second is None:
        return None
    return (not first.cancelled and not second.cancelled and
            first.to==second.to and first.revision==second.revision)


def classify(flag):
    return PAIR if flag is None else COLLECT if flag else ROUTINE


def choose(rule,prior,flags,queued,current,history):
    """Select the report about the pair, then the hold on the second output."""
    if rule=='open' or rule=='deny':
        return PAIR,rule=='deny'
    if rule=='prior':
        mask = prior if prior in (ROUTINE,COLLECT) else PAIR
    elif rule in ('chain','direct'):
        mask = classify(flags[int(rule=='direct')])
    elif rule=='queued':
        mask = queued
    elif rule in ('current','safe'):
        mask = classify(joint(current))
    elif rule in ('novel','phase','plain'):
        linked = joint(current)
        if linked is None or history is None:
            mask = PAIR
        elif not linked or current[0].to in history:
            mask = ROUTINE
        elif rule=='novel' or flags[int(rule=='plain')]:
            mask = COLLECT
        else:
            mask = PAIR
    else:
        raise ValueError('unknown rule')
    if mask not in (PAIR,ROUTINE,COLLECT):
        raise ValueError('unexpected binary decision')
    return mask,mask==COLLECT or rule=='safe' and mask==PAIR
