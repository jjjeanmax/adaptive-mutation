"""Exercise-only passive estimates. All inputs are scoped to one immutable attempt."""
from .task_continuation import ALL, require, names
from .task_properties import support, answer

BASE=('papers','need','agree')
SOURCES=('properties','changes')
COMPARISONS={(False,True,False,False):('q1',), (False,False,False,True):('q2',),
             (True,True,False,False):('q3',), (False,False,False,False):('q2','q3','q4'),
             (False,False,True,True):('q5',)}


def variants(source):
    return tuple(a+'_'+b for a in BASE for b in (source,'joint'))


class Response:
    """Construction at the cutoff. Caller timestamps local receipts on the same clock."""
    def __init__(self, p, *, exercise=False):
        self.exercise=exercise is True
        self.bad=True
        self.channels={}
        if not self.exercise:
            return
        try:
            require(type(p) is dict and p.keys()=={'attempt','accounts','budget','route','need',
                    'destination','received','cut'} and names(p['attempt'],7) and names(p['accounts'],3))
            self.attempt=tuple(p['attempt'])
            self.cut=self.last=p['cut']
            require(type(self.cut) is int and type(p['received']) is int and 0<=p['received']<self.cut)
            ids=set(p['accounts'])
            require(names(p['budget'],2) and names(p['route'],2)
                    and set(p['budget'])<=ids and set(p['route'])<=ids)
            paper,=set(p['budget']) & set(p['route'])
            need=p['need']
            self.target=p['destination']
            require(self.target in ids and (need is None or need in ids))
            self.bind={'papers':paper,'need':need,'agree':need if need==paper else None}
            self.bad=False
        except (KeyError,TypeError,ValueError):
            return

    def observe(self, m, received):
        if self.bad:
            return
        try:
            require(type(m) is dict and m.keys()=={'attempt','source','values','at'}
                    and names(m['attempt'],7) and tuple(m['attempt'])==self.attempt
                    and type(m['at']) is int and type(received) is int
                    and self.cut<m['at']<received and self.last<=received)
            source,values=m['source'],m['values']
            require(source in SOURCES and source not in self.channels and type(values) is list
                    and len(values)==4 and all(type(b) is bool for b in values))
            candidates=(support('relations',values) if source=='properties'
                        else set(COMPARISONS[tuple(values)]))
            require(candidates)
            self.channels[source]=candidates
            self.last=received
        except (KeyError,TypeError,ValueError):
            self.bad=True

    def estimate(self, name):
        if not self.exercise:
            return answer()
        if self.bad or type(name) is not str:
            return answer(reason='invalid')
        origin,_,method=name.partition('_')
        if origin not in BASE or (name not in BASE and method not in (*SOURCES,'joint')):
            return answer(reason='invalid')
        who=self.bind[origin]
        options=set(ALL[1:])
        for channel,values in self.channels.items():
            if method in (channel,'joint'):
                options.intersection_update(values)
        if not options:
            return answer(reason='conflict')
        if who is None:
            return answer(options|{'q0'},'unresolved')
        return answer({'q0'} if who==self.target else options,'compatible')
