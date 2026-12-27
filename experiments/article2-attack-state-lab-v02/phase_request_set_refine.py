"""Conservative refinement of a multivalued phase response, on passive evidence."""
from phase_request_set_expansion import ALL, ExpandedPhase, fixed, ordered, operation, valid

NAMES = ('two','agree','supported')


def refine(triple,allowed):
    if not valid(triple):
        return (ALL,)*3
    base,x,y = triple
    same = (base,)*3
    if base.bit_count()==1:
        return same
    single = base & x & y
    if single.bit_count()!=1 or single not in (x,y):
        return same
    return (single if x==y else base,single,single if triple in allowed else base)


class RefinedPhase(ExpandedPhase):
    """Report one selected method. TaskStream also gets the unmodified baseline."""
    def __init__(self,short,long,allowed,method='agree'):
        super().__init__(short,long,[])
        if method not in NAMES:
            raise ValueError('method')
        self.index = NAMES.index(method)
        self.allowed = frozenset(tuple(v) for v in allowed)
        if any(not valid(t) or refine(t,())[1]==t[0] for t in self.allowed):
            raise ValueError('invalid support')

    def decide(self,options,kind):
        triple = fixed(options,kind,self.models)
        return refine(triple,self.allowed)[self.index],triple[0]

    def begin(self,at,method,service,kind):
        return self.decide(self.tracker.begin(at,method,service,kind),kind)

    def infer(self,history,method,service,kind):
        if history is None or not operation(method,service,kind):
            return ALL,ALL
        return self.decide({(ordered(history,method,service,kind),None)},kind)
