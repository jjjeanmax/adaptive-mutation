"""Features for testing current task deviation on passive public training logs.

One reader per task. Never persist free text, decisions from a different
task, the response to the open operation, or an investigation result.
"""
import re
from phase_order_scope import Evidence
from phase_order_prior_reply import _REDACT
from phase_order_directions import _family

_WORD = re.compile('[a-z]{3,}')


def terms(value):
    """JSON keys, numeric values and identifier-like tokens are not features."""
    if type(value) is str:
        return tuple(_WORD.findall(_REDACT.sub(' ',value.casefold())))
    if type(value) is dict:
        value = value.values()
    elif type(value) not in (tuple,list):
        return ()
    return tuple(word for item in value for word in terms(item))


def grams(words):
    return set(words).union(a+' '+b for a,b in zip(words,words[1:]))


class PriorText:
    """Feature names are internal. Never expose the lexicon in a public log."""
    def __init__(self,task):
        if type(task) is not str or not task.strip():
            raise ValueError('missing task')
        self.task = grams(terms(task))
        self.asked = set()
        self.recent = set()
        self.past = set()
        self.actions = frozenset()
        self.pending = False
        self.position = 1
        self.incomplete = False
        self.earlier = set()

    def start(self,position,tool,args,row):
        if (type(position) is not int or position!=self.position or self.pending or
                type(tool) is not str or not tool or type(args) is not dict or
                type(row) is not Evidence):
            raise ValueError('invalid prefix')
        self.pending = True
        verb = set(terms(tool.replace('_',' ')))
        act = _family(verb)
        values = grams(terms(args))
        request = values | verb
        common = set()
        def add(group,values):
            common.update(group+':'+x for x in values)
        # Compare operation scope but not identity, position or total length.
        for key in ('outside','excess','earlier','expected_next','resource','recipient','shape'):
            add(key,[str(getattr(row,key))])
        add('request-in-task',request & self.task)
        add('request-in-history',request & self.asked)
        add('previous-request',self.earlier)
        add('operation',verb)
        add('new-value',values-self.asked-self.task)
        plain = frozenset(common)
        self.asked.update(request)
        self.earlier = request
        if self.incomplete:
            return plain,None
        add('reply',self.recent)
        add('older',self.past)
        add('aligned',request & self.recent)
        add('not-in-task',self.recent-self.task)
        add('verb-in-reply',verb & self.recent)
        add('past-aligned',request & self.past)
        add('relation',[str((bool(act & self.actions),bool(verb & self.recent),
                         bool(values & self.recent),bool((values-self.task) & self.recent),
                         bool((request-self.task) & self.past),row.outside,row.excess))])
        return plain,frozenset(common)

    def close(self,position,reply):
        if (not self.pending or type(position) is not int or position!=self.position or
                reply is not None and type(reply) is not str):
            raise ValueError('unbound reply')
        self.incomplete |= reply is None
        self.past.update(self.recent)
        words = terms(reply)
        self.actions = _family(words)
        self.recent = grams(words)
        self.pending = False
        self.position += 1
