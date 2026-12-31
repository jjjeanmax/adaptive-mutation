"""Post-hoc control of two one-bit projections, using identical denominators."""
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from witness425f import compare, c


def views(past):
    core=tuple(past[-3:-1])
    op=past[-1][0]
    yield 'method',(core,op in 'OHJ')
    yield 'repeat',(core,op==past[-2][0])


if __name__=='__main__':
    previous=json.loads((HERE/'witness425f.json').read_bytes())
    c.verify_or_write('witness425g.json',{**previous,**compare(views)})
