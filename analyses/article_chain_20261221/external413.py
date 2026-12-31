"""Audit one published inquiry in memory. Persist only aggregate counts."""
from collections import Counter
from datetime import datetime
import hashlib
from itertools import combinations
import json
from pathlib import Path
import re
import subprocess
import pymupdf as fitz

URL = 'https://www.govinfo.gov/content/pkg/GOVPUB-HS-PURL-gpo61603/pdf/GOVPUB-HS-PURL-gpo61603.pdf'
PIN = '9e5527ad935f2b6538d2a8aac0b65eed0d696a788ae237f7337d87f5fcdb84a7'


def require(condition):
    if not condition:
        raise ValueError('incompatible source or inconsistent aggregate')


def read_table(doc):
    records = []
    for page in doc[17:20]:
        words = page.get_text('words')
        starts = [y for x,y,_,_,w,*rest in words if 410<x<473 and
                  re.fullmatch(r'\d+/\d+/15',w)]
        stop = min([y for x,y,_,_,w,*rest in words if w.startswith('*This')] + [709])
        for low, high in zip(starts, starts[1:]+[stop]):
            def part(a,b):
                return ' '.join(w for x,y,_,_,w,*rest in words
                                if a<=x<b and low-2<=y<high-2)
            # Skip both title and name. The symbol can be attached to a word.
            marker = any(w.endswith('†') for x,y,_,_,w,*rest in words
                         if x<260 and low-2<=y<high-2)
            office = part(260,362)
            grade = part(362,412).replace(' ','-')
            stamp = datetime.strptime(part(412,580),'%m/%d/%y %I:%M %p')
            records.append((stamp,office,grade,marker))
    return records


def frontier(rows, fields):
    # A decision is constant within an equivalence class. Columns are
    # aggregate label counts, never fields available to a predictor.
    groups = {}
    for features, need in rows:
        key = tuple(features[i] for i in fields)
        groups.setdefault(key, [0,0])[int(need)] += 1
    cells = list(groups.values())
    # Budget: zero mistaken exclusions among 4 and at most 2 among 41.
    # DP permits abstention, class 0, or class 1 for the entire cell.
    states = {(0,0,0,0)}
    for no, yes in cells:
        states |= {(tn+no,tp,fn+yes,fp) for tn,tp,fn,fp in states if fn+yes==0} | {
            (tn,tp+yes,fn,fp+no) for tn,tp,fn,fp in states if fp+no<=2}
    return dict(cells=len(cells),mixed=sum(bool(a*b) for a,b in cells),
                opposite_pairs=sum(a*b for a,b in cells),
                minimum_errors=sum(min(a,b) for a,b in cells),
                no_need_in_mixed=sum(a for a,b in cells if b),
                most_no_need_correct=max(s[0] for s in states),
                most_need_correct=max(s[1] for s in states),
                can_meet_counts=any(a>=33 and b==4 for a,b,_,_ in states))


def audit(data):
    require(len(data)==45 and all(t[1] and t[2] for t in data))
    require([i for i,t in enumerate(data,1) if t[-1]]==[5,11,18,45])
    require([t[0] for t in data]==sorted(t[0] for t in data))
    rows = [((office,grade,stamp.date()),need) for stamp,office,grade,need in data]
    names = ('office','grade','day')
    bounds = {}
    for j in range(4):
        for fields in combinations(range(3),j):
            tag = '+'.join(names[i] for i in fields) or 'same_action_record'
            v = frontier(rows,fields)
            # Direct cross-label double count, independent of grouping logic.
            matches = [(u,w) for u,(_,a) in enumerate(rows) if a
                       for w,(_,b) in enumerate(rows) if not b and
                       all(rows[u][0][i]==rows[w][0][i] for i in fields)]
            require(len(matches)==v['opposite_pairs'])
            require(len({w for u,w in matches})==41-v['most_no_need_correct'])
            bounds[tag] = v
    # A deliberately simple exploratory check. Earlier is strict even
    # within a tie. Neither prior nor current investigation labels are inputs.
    counts = Counter()
    for stamp,office,_,need in data:
        prior = any(t<stamp and other==office for t,other,_,_ in data)
        counts[('need' if need else 'no_need')+('_earlier' if prior else '_first')] += 1
    return dict(sha256=PIN,source=URL,employees=len(data),need=4,no_need=41,
                frontier=bounds,earlier_office=counts)


if __name__ == '__main__':
    buf = subprocess.check_output(['curl.exe','-q','-fsSL','--max-time','60',URL])
    require(hashlib.sha256(buf).hexdigest()==PIN)
    with fitz.open(stream=buf,filetype='pdf') as doc:
        require(len(doc)==29)
        out = audit(read_table(doc))
    path = Path(__file__).with_suffix('.json')
    if path.exists():
        require(json.loads(path.read_bytes())==out)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(out,f,sort_keys=True,indent=2)
            f.write('\n')
    print(out['earlier_office'])
    for tag,v in out['frontier'].items():
        print(tag,*v.values())
