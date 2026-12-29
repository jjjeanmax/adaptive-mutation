"""Build a separate passive experimental core. Keep the 265 and 334C binaries intact."""
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build334c as old

NAME = 'continued335c'


def variant():
    source = old.variant()
    for before,after in [
        ('from phase_request_arrival import Call, Result, Seen',
         'from phase_request_arrival import Call, Result, Seen\n'
         'from phase_request_next_read import observed, record_read'),
        ('    cdef bint absolute, relative',
         '    cdef bint absolute, relative\n'
         '    cdef dict grants\n    cdef list reads\n    cdef readonly int recovered'),
        ('        self.absolute=absolute',
         '        self.grants={}\n        self.reads=[None,None]\n        self.recovered=0\n'
         '        self.absolute=absolute'),
        ('        if n==0:\n            return\n        if tick-p.last>GAP:',
         '        self.reads[k]=record_read(group,self.tick)\n'
         '        if n==0:\n            return\n        if tick-p.last>GAP:'),
        ('        if rotated:\n            self.retired.add(q[1])',
         '        if rotated:\n            self.retired.add(q[1])\n'
         '            self.grants.pop(q[1],None)\n'
         '            if access_source and witness is True and q[4]==OPEN and q[2]=="POST":\n'
         '                self.grants[result[1]]=self.tick'),
        ('            if not self.advance(at,receipts,notice,notes):\n                return self.stop()',
         '            if not self.advance(at,receipts,notice,notes):\n                return self.stop()\n'
         '            if notice is not None or change is not None:\n'
         '                self.grants.clear()\n'
         '            elif q[1] in self.grants:\n'
         '                gate=self.live.get(q[1])\n'
         '                if gate is not None and not gate[3] and self.grants[q[1]]==gate[2]:\n'
         '                    if observed(self.reads[gate[0]],gate[2],at,q,receipts,notes):\n'
         '                        self.live[q[1]]=(gate[0],gate[1],gate[2],True)\n'
         '                        self.recovered+=1')]:
        if source.count(before)!=1:
            raise ValueError(before)
        source = source.replace(before,after)
    return source


if __name__=='__main__':
    text = variant()
    old.variant = lambda:text
    old.NAME = NAME
    old.build(Path(sys.argv[1]).resolve(strict=True))
