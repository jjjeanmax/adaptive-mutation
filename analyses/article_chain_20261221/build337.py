"""Compile an isolated copy of 336C with an optional initial history rule."""
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build336c

NAME = 'initial337'


def variant():
    source = build336c.variant()
    for before,after in [
        ('from phase_request_granted_use import',
         'from phase_request_initial_use import InitialUse\nfrom phase_request_granted_use import'),
        ('    cdef readonly int recovered',
         '    cdef readonly object initial\n    cdef readonly int recovered'),
        ('bint absolute, bint relative):\n        self.grants={}',
         "bint absolute, bint relative, mode):\n        self.initial=InitialUse(mode)\n        self.grants={}"),
        ('        self.pending=q\n        self.seen.add(q[0])',
         '''        gate=self.live.get(q[1])
        if self.initial.open and self.initial.accept(at,q,gate,receipts,notes,notice,change):
            self.live[q[1]]=(gate[0],gate[1],gate[2],True)
        self.pending=q
        self.seen.add(q[0])'''),
        ('        self.groups[k].append((q,result,witness,width,access_source))',
         '''        if self.initial.open:
            self.initial.close(self.tick,q,result,witness,access_source)
        self.groups[k].append((q,result,witness,width,access_source))''')]:
        if source.count(before)!=1:
            raise ValueError(before)
        source = source.replace(before,after)
    return source


if __name__=='__main__':
    directory = Path(sys.argv[1]).resolve(strict=False)
    if directory.drive.upper()!='G:':
        raise ValueError('volume')
    directory.mkdir(exist_ok=True)
    text = variant()
    old = build336c.build335c.old
    old.variant = lambda:text
    old.NAME = NAME
    old.build(directory)
