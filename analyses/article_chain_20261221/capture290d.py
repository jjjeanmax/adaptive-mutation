"""Only earlier replies and the current request. No reference annotations."""
import json
from pathlib import Path
import sys
import capture290 as k
from capture290 import HERE, check, a, b, m, base, verify_or_write
from phase_routine_language import RoutineLanguage


DEST = HERE/'forecasts290d.json'
LOCK = '61ab640a640706688f86b1c8e8fed202f0c159001ecb2f1e24b948f94e8b8e79'


def pins():
    paths = (Path(__file__), HERE/'PLAN290D.md', a.LAB/'phase_routine_language.py', k.DEST)
    check(a.c.digest(k.DEST) == LOCK)
    return {p.name:a.c.digest(p) for p in paths}


def intake(stream):
    observed = RoutineLanguage()
    for at, q, *_ in stream:
        yield observed.begin(at, q)
        observed.close(next(stream)[0])


def ordinary(name):
    kind, n, step, _, _ = name.split('/')
    observed = RoutineLanguage()
    for at, q, r in k.routine(kind, int(n), int(step)):
        flag = observed.begin(at, q)
        if q.method == 'GET':
            yield flag
        observed.close(r)


def capture(root):
    stamp = pins()
    flags = {}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        computed = {}
        for mode in b.MODES:
            _,run,case,_ = b.prepare(rec,i,mode)
            identity = ('clean',i) if case=='clean' else (case,run)
            if identity not in computed:
                computed[identity] = m.pack(bytes(intake(base.archive(rec,i,mode))))
            flags[f'{i}/{mode}'] = computed[identity]
        check(len(computed)==49)
    controls = {key:list(ordinary(key)) for key in json.loads(k.DEST.read_bytes())['controls']}
    check(len(controls)==480 and pins()==stamp and len(flags)==2340)
    return dict(pins=stamp, flags=flags, controls=controls, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv)>2))
