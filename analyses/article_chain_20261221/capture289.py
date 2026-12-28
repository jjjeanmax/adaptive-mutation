"""Freeze the same-clock read prefix. No current result or reference is an input."""
from itertools import product
from pathlib import Path
import sys
import capture288m as m
from capture288 import HERE, a, b, base, check, old, verify_or_write
from phase_registration_guard import RegistrationPrefix


DEST = HERE/'forecasts289.json'


def pins():
    paths = (Path(__file__), HERE/'PLAN289.md', a.LAB/'phase_registration_guard.py',
             a.LAB/'phase_guarded_copy.py',m.DEST,m.c.DEST)
    return m.pins() | {p.name:a.c.digest(p) for p in paths}


def intake(stream):
    prefix = RegistrationPrefix()
    for at,q,*_ in stream:
        yield prefix.before_read(at,q)
        next(stream)


def capture(root):
    stamp = pins()
    records = {}
    controls = 0
    for i,rec in enumerate(a.ARCH.m.source(root)):
        computed = {}
        for mode in b.MODES:
            _,run,case,_ = b.prepare(rec,i,mode)
            identity = ('clean',i) if case=='clean' else (case,run)
            if identity not in computed:
                computed[identity] = m.pack(bytes(intake(base.archive(rec,i,mode))))
            records[f'{i}/{mode}'] = computed[identity]
        check(len(computed)==49)
    check(len(records)==12*195)
    for option,pattern,step in product(old.OPTIONS,old.PATTERNS,old.STEPS):
        for start,n in product((0,1),(2,4,8,16,32)):
            flags = list(intake(old.routine(pattern,option,start,step,n)))
            check(len(flags)==2*n and not any(flags))
            controls += len(flags)
    for args in product((0,1),(0,1),range(7)):
        flags = list(intake(m.irregular(*args)))
        check(len(flags)==32 and not any(flags))
        controls += 32
    check(stamp==pins())
    return dict(pins=stamp, flags=records, controls_unaffected=controls, corporate=None,
                delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)>2))
