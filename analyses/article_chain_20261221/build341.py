"""Analytical variant. Preserve the frozen core and never synthesize an ACK."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import build340 as base

OUT = Path('G:/dissertation/Lab02/series341')


def variant():
    src = base.variant('dense')
    for old,new in (
        ('    def __init__(self, tree, rules):',
         '    cdef object links\n\n    def __init__(self, tree, rules, links=None):\n        self.links = links'),
        ('        if not entry[3]:',
         '        if not entry[3] and (self.links is None or\n'
         '                self.links.get(q[0]) != (q[1],entry[1],entry[2],at)):'),
        ('        other.live = self.live.copy()',
         '        other.links = self.links\n        other.live = self.live.copy()')):
        if src.count(old)!=1:
            raise ValueError('source changed')
        src=src.replace(old,new)
    return src


if __name__=='__main__':
    base.builder.NAME='linked341'
    base.builder.variant=variant
    base.builder.build(OUT.resolve(strict=True))
