"""Check prediction equality at every request, not just totals."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture471 as c


def main():
    records,pins,meta = c.capture(False)
    seal = c.load('seal471.json')
    c.require(c.seal_digest(pins)==seal['observations'])
    c.require(all(meta[k]==seal[k] for k in meta))
    a,b = (c.RULES.index(k) for k in ('pooled','operation'))
    for i,channel in enumerate(c.CHANNELS):
        pairs = [(r[a],r[b]) for rec in records for masks in rec[-1] for r in masks[i]]
        c.require(len(pairs)==231656)
        print(channel,sum(x!=y for x,y in pairs),'different of',len(pairs))
    c.require(dict(seal=seal,**c.score(records,pins))==c.load('results471.json'))


if __name__ == '__main__':
    main()
