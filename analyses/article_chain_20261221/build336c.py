"""Isolated experimental copy of 335C with a different criterion for history."""
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import build335c

NAME = 'confirmed336c'


def variant():
    source = build335c.variant()
    for before,after in [
        ('from phase_request_next_read import','from phase_request_granted_use import'),
        ('self.grants[result[1]]=self.tick','self.grants[result[1]]=(self.tick,q[3])'),
        ('self.grants[q[1]]==gate[2]', 'self.grants[q[1]][0]==gate[2]'),
        ('observed(self.reads[gate[0]],gate[2],at,q,receipts,notes)',
         'observed(self.reads[gate[0]],gate[2],self.grants[q[1]][1],at,q,receipts,notes)')]:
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
    build335c.old.variant = lambda:text
    build335c.old.NAME = NAME
    build335c.old.build(directory)
