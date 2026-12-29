"""Joint delivery compared with alternative approved linear views.

Finite homogeneous integer measurement programs only. The caller attests
the complete plan on the same input snapshot for this single use. A
recipient retaining earlier results requires an expanded observation.
The trusted policy is a union of allowable row spaces, NOT their sum.
"""
from typing import NamedTuple
from phase_release_scope import Binding, Part, WIDTH, _valid, _rows, _rank


class Options(NamedTuple):
    binding: Binding
    bases: tuple
    allow_full: bool


class Assessment(NamedTuple):
    kind: str = 'unknown'
    scope: str = 'unknown'
    dimension: int = -1
    contained: int = 0


def review(current, parts, options, *, complete):
    if (complete is not True or not _valid(current)
            or type(parts) is not tuple or len(parts)!=2
            or type(options) is not Options or type(options.allow_full) is not bool
            or not _valid(options.binding) or options.binding!=current
            or type(options.bases) is not tuple or not 1<=len(options.bases)<=16):
        return Assessment()
    for i,p in enumerate(parts):
        if (type(p) is not Part or not _valid(p.binding) or p.binding!=current
                or type(p.index) is not int or p.index!=i or not _rows(p.rows)):
            return Assessment()
    views = options.bases
    if any(not _rows(v) or _rank(v)!=4 for v in views):
        return Assessment()
    rows = parts[0].rows + parts[1].rows
    dim = _rank(rows)
    contained = sum(_rank(v + rows)==4 for v in views)
    kind = ('complete' if dim==WIDTH else
            'summary' if dim==4 and contained else 'unknown')
    return Assessment(kind,'within' if contained or options.allow_full else 'outside',dim,contained)
