"""Finite counterexample for two open requests. No traces or timing measurements."""
from collections import Counter, defaultdict
from itertools import product
from typing import NamedTuple


class View(NamedTuple):
    first: int
    receiver: int
    mandatory: bool
    revised: bool | None


def state(v, trust_record):
    """Return possible compliance values. None means incomplete observations."""
    if v.mandatory:
        return {v.first == v.receiver}
    if trust_record and v.revised is not None:
        return {(v.first != v.receiver) == v.revised}
    return {False, True}


def cases(mode):
    # A revision keeps both requests eligible but moves the second to the front.
    for first, actual in product(range(2),repeat=2):
        for changed in ([False] if mode=='fixed' else [False,True]):
            owner = 1-first if changed else first
            receipt = {'valid': (changed,7), 'wrong': (not changed,7),
                       'missing': None, 'late': (changed,9), 'tie': (changed,8),
                       'fixed': None}[mode]
            cut = 8
            observed = receipt[0] if receipt and receipt[1] < cut else None
            yield View(first,actual,mode=='fixed',observed), actual==owner


def examine(rows):
    groups = defaultdict(Counter)
    blind, informed, strict = Counter(), Counter(), Counter()
    for v,y in rows:
        groups[v][y] += 1
        for c,out in ((blind,{v.first==v.receiver}),(informed,state(v,True)),(strict,state(v,False))):
            c['wrong' if y not in out else 'correct' if len(out)==1 else 'ambiguous'] += 1
    def counts(c):
        return c['correct'], c['wrong'], c['ambiguous']
    best = sum(max(c.values()) for c in groups.values())
    return len(groups), best, counts(blind), counts(informed), counts(strict)


def main():
    clean = (4,0,0)
    half = (4,4,0)
    unknown = (0,0,8)
    expected = {'fixed':(4,4,clean,clean,clean), 'valid':(8,8,half,(8,0,0),unknown),
                'wrong':(8,8,half,(0,8,0),unknown)}
    for m in ['missing','late','tie']:
        expected[m]=(4,4,half,unknown,unknown)
    for m, ref in expected.items():
        rows = list(cases(m))
        if examine(rows)!=ref or examine(reversed(rows))!=ref:
            raise ValueError(m)
        print(m,len(rows),ref)
    for a,b in [('valid','wrong'),('missing','late'),('missing','tie')]:
        union = [*cases(a),*cases(b)]
        if examine(union)[1] != len(union)//2:
            raise ValueError('different views')
        print(a,b,'best',examine(union)[1],len(union))


if __name__ == '__main__':
    main()
