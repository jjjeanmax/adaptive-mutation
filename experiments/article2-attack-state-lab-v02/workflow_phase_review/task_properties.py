"""Passive two-channel update. Only the explicit exercise profile has a known codebook."""
from .task_continuation import ALL, eligible, names, observed, require


EARLY = ('documents', 'checked')
LATE = ('columns', 'relations', 'joint', 'guard')
CHANNELS = {'columns': ('columns','joint','guard'), 'relations': ('relations','joint','guard')}
COMPATIBLE = {('k','body','k','k'): ('q1','q3'), ('k','body','k','body'): ('q2',),
              ('k','body'): ALL[1:]}


def properties(key, body, result, transitions):
    """Emit only comparisons to the actual operands, never the result or table."""
    return [type(result) is int and result == len(key),
            type(result) is int and result in (0,1),
            type(result) is str and result in transitions,
            type(result) is str and result == body]


def support(kind, values):
    require(type(values) is list)
    if kind == 'columns':
        return set(COMPATIBLE[tuple(values)])
    require(kind=='relations' and len(values)==4 and all(type(x) is bool for x in values))
    # A true predicate supplies candidates. Equal results retain every explanation.
    return {p for yes,group in zip(values,[('q1',),('q2','q3'),('q4',),('q5',)])
            if yes for p in group}


def answer(phases=ALL, reason='outside_exercise'):
    return dict(phases=[q for q in ALL if q in phases],reason=reason,
                automatic_defender_action_authorized=False)


class Observer:
    """One local stream per attempt. Retain all explanations when the input is inconsistent."""
    def __init__(self, snapshot, grant, *, exercise=False):
        self.exercise = exercise is True
        self.invalid = True
        self.groups = {}
        if not self.exercise:
            return
        try:
            index = observed(snapshot)
            self.cut = snapshot['cut']
            self.attempt = tuple(snapshot['attempt'])
            self.previous = self.cut
            target = snapshot['request']['destination']
            ordinary = eligible(index,'strict')
            self.basic = self.checked = set(ALL)
            if ordinary and len(ordinary)==1:
                self.basic = {'q0'} if target in ordinary else set(ALL[1:])
                if (type(grant) is dict and grant.keys()=={'attempt','version','allowed','received'}
                        and grant['attempt']==snapshot['attempt'] and type(grant['version']) is int
                        and grant['version']==max(index['notice'])
                        and type(grant['received']) is int and 0<=grant['received']<self.cut
                        and names(grant['allowed'],2) and set(grant['allowed']) <= set(snapshot['accounts'])
                        and ordinary <= set(grant['allowed'])):
                    self.checked = self.basic
            self.invalid = False
        except (ValueError,TypeError,KeyError,IndexError):
            return

    def decide(self, method):
        if not self.exercise:
            return answer()
        if self.invalid or method not in EARLY+LATE:
            return answer(reason='invalid')
        options = self.checked if method in ('checked','guard') else self.basic
        possible = set(ALL[1:])
        for name, group in self.groups.items():
            if method in CHANNELS[name]:
                possible.intersection_update(group)
        if not possible:
            return answer(reason='inconsistent_work')
        return answer(options & (possible | {'q0'}),
                      'uncertain_assignment' if 'q0' in options and len(options)>1 else 'compatible')

    def accept(self, msg, receipt):
        if not self.exercise or self.invalid:
            return
        try:
            require(type(msg) is dict and msg.keys()=={'attempt','source','values','at'}
                    and type(msg['attempt']) is list and tuple(msg['attempt'])==self.attempt
                    and type(msg['at']) is int and type(receipt) is int
                    and self.cut < msg['at'] < receipt and self.previous<=receipt
                    and msg['source'] in CHANNELS and msg['source'] not in self.groups)
            kind = msg['source']
            self.groups[kind] = support(kind,msg['values'])
            self.previous = receipt
        except (KeyError,TypeError,ValueError):
            self.invalid = True
