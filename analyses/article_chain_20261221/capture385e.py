"""Freeze coverage-preserving alternatives before scoring. See PLAN385E."""
from functools import lru_cache
import sys
import json
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385d import HERE, store, check, digest, series, trials, external, factory, symbol
from phase_dispatch_automaton import CoverObserver, CoverLanguage

LABELS=('cover','cover_guard')


def both():
    baseline,language,other,_=factory()
    cover=CoverLanguage(language._table)
    # Verify the 385D brute-force alphabet includes every trained token,
    # every suffix category, and at least one out-of-table value per method.
    codes={200,401,404,409,503}
    for m in (0,1):
        check(language.codes[m]<codes)
        check({symbol(m,c) for c in codes}==set(range(4+4*m,8+4*m)))

    @lru_cache(maxsize=1024)
    def run(sequence):
        cursor=CoverObserver(cover,other)
        out=[]
        for i,(m,status) in enumerate(sequence):
            out.append(cursor.take(i,m))
            cursor.returned(i,status)
        cursor.retire()
        return tuple(out)
    return run,baseline


def main():
    run,_=both()
    seals=[digest(list(trials(r,run))) for r in series('316c')]
    tests=external(run)
    store('seal385e.json',dict(series=seals,controls=digest(tests),
                                prior=digest(json.loads((HERE/'seal385d.json').read_bytes()))))
    print(len(seals),digest(seals))


if __name__=='__main__':
    main()
