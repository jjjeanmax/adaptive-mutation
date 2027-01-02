"""Recompute 4/32 visibility limits from pinned labels, one record at a time.

Run locally with python -I -B ceiling485.py. Only aggregate counts go to
stdout. No requests, task identifiers, per-record rows or labels are saved.
"""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture401b import inputs
from calibrate364 import visible
from verify485c import FP, reference, require


def calculate():
    rows = defaultdict(lambda: defaultdict(Counter))
    for src,_,_,shift,lines in inputs(True):
        count,shown = Counter(),Counter()
        for line in lines:
            for i,q in enumerate(line):
                count[q] += 1
                shown[q] += int(visible('4/32',i,shift))
        require(count and set(count)<=set(range(6)),'empty or invalid record')
        # An absent phase is not assessed. A completely hidden one is.
        deficit = {q:max(0,(4*n+4)//5-shown[q]) for q,n in count.items()}
        for name in (src,'r04+r05' if src!='r06' else None):
            if name is None:
                continue
            for cohort in (('present','six') if len(count)==6 else ('present',)):
                tab = rows[name+'/'+cohort]
                for q,n in count.items():
                    tab['q'+str(q)].update(records=1,possible=int(deficit[q]==0),
                        n=n,visible=shown[q],missing=n-shown[q],shortfall=deficit[q])
                tab['all'].update(records=1,possible=int(not any(deficit.values())),
                    n=sum(count.values()),visible=sum(shown.values()),
                    missing=sum(count.values())-sum(shown.values()),
                    shortfall=sum(deficit.values()))
    return rows


def main():
    rows = calculate()
    ref = reference('485c',FP)
    require(set(rows)=={s+'/'+c for s in ('r04','r05','r06','r04+r05')
                        for c in ('present','six')},'cohorts')
    for s in ('r04','r05','r06'):
        prefix = s+'/4/32/legacy'
        blocks = ref['blocks'][prefix]
        for c,n,p in (('present','n','possible'),('six','six','possible_six')):
            tab = rows[s+'/'+c]
            a = tab['all']
            require(a['records']==blocks[n] and a['possible']==blocks[p],s)
            for q in range(6):
                tag = 'q'+str(q)
                r = tab[tag]
                require(0<r['records']<=a['records'] and
                        r['records']-r['possible']<=a['records']-a['possible'],s)
                if c=='six':
                    require(r['records']==a['records'],s)
                else:
                    base = ref['totals'][prefix+'/'+tag]
                    require(all(base[k]==r[k] for k in ('n','missing')),tag)
    print(json.dumps(rows,sort_keys=True,indent=2))


if __name__=='__main__':
    main()
