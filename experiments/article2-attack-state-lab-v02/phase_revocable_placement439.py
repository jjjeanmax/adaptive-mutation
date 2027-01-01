"""Online refinements. A hint may expire while the logical session survives."""
from phase_session_placement439 import Observer, MODES

RULES = ('agree','placed','reject','continuous','protected','protected_all')


def preserve(before,after):
    """Keep the original alternatives if the phase projection would shrink."""
    return after if before[0] | before[1] == after[0] | after[1] else before


class Lifetime:
    def __init__(self):
        self.current = [None,None]

    def finish(self,lane,op,code,opened,continuous):
        if op=='O':
            self.current[lane] = opened if code==200 or (not continuous and code is None) else None
        elif op=='G' or code in (401,409) or (continuous and code is None):
            self.current[lane] = None

    def applies(self,session):
        return session is not None and sum(x is session for x in self.current)==1


class Revocable(Observer):
    def __init__(self,kernel,graphs,channels):
        super().__init__(kernel,graphs,channels)
        self.limits = [(Lifetime(),Lifetime()) for _ in MODES]

    def issue(self,method,op,private,shared,waiting,notice,skip=False):
        rows = super().issue(method,op,private,shared,waiting,notice,skip)
        out = []
        for (base,_,_,placed,gap,control),(visible,strict) in zip(rows,self.limits,strict=True):
            actual = gap if skip else placed
            revoked = actual if visible.applies(private) else base
            continuous = actual if strict.applies(private) else base
            out.append((base,actual,revoked,continuous,preserve(base,actual),
                        preserve(base,control) if not skip else base))
        return tuple(out)

    def returned(self,lane,code,new_session,shared,hide):
        if not self.pending:
            raise ValueError('missing admission')
        op = self.pending[0]
        super().returned(lane,code,new_session,shared,hide)
        for i,pair in enumerate(self.limits):
            for j,limit in enumerate(pair):
                limit.finish(lane,op,None if i and hide else code,new_session,bool(j))
