"""Post hoc selection audit using the alternative reader of 148.

Each earlier first cut is saved as one set of typed objects. Retrieve
all prior sets with at least one current object, then test intersections.
"""
from collections import Counter, defaultdict
from hashlib import file_digest
from itertools import groupby
import json
from pathlib import Path
import sys
import crosscheck148 as alt
from crosscheck148 import require
from joint169 import HERE


def rows(cases, excluded):
    index = defaultdict(list)
    history = {}
    stamp = lambda row:row.first
    for _, group in groupby(sorted(cases, key=stamp),stamp):
        batch = [(frozenset(c.signature), c.objects-excluded,c.grade) for c in group]
        for sig, current, grade in batch:
            old = current & index.keys()
            counts = tuple((sum(k==x for k,_ in current),sum(k==x for k,_ in old))
                           for x in alt.OBJECTS)
            code = alt.classify(current,sig,history)
            types = lambda s:len({k for k,_ in s})
            if types(current)<2:
                r = 0
            elif types(old)<2:
                r = 1
            else:
                r = 2+int(any(types(current & other)>=2
                              for obj in old for other in index[obj]))
            yield sig,code,counts,r,alt.LABEL[grade]
        for sig, objects, _ in batch:
            for obj in objects:
                if history.setdefault(obj,sig)!=sig:
                    history[obj] = None
                index[obj].append(objects)


def summary(table):
    counts = Counter()
    for c in table.values():
        pos = c['tp',2]*c['bp',3]
        neg = c['tp',3]*c['bp',2]
        same = sum(c['tp',v]*c['bp',v] for v in (2,3))
        counts.update(higher=pos, lower=neg, equal=same, all=pos+neg+same,
                      informative_cells=int(bool(pos+neg)), pairs=min(c['tp',2]+c['tp',3],
                                                                       c['bp',2]+c['bp',3]))
    return dict(counts)


def recount(cases, excluded, expected):
    labels = ('pool', 'org', 'signature', 'org_signature', 'org_signature_context', 'full')
    tables = {name:defaultdict(Counter) for name in labels}
    states = {name:[0]*4 for name in ('tp','bp')}
    for org,records in cases.items():
        for signature,context,counts,state,grade in rows(records.values(),excluded):
            if grade=='fp':
                continue
            states[grade][state] += 1
            if state<2:
                continue
            view = (None, org, signature, (org,signature), (org,signature,context),
                    (org,signature,context,counts))
            for name,key in zip(labels,view,strict=True):
                tables[name][key][grade,state] += 1
    require(states==expected['state_counts'])
    result = {k:summary(table) for k,table in tables.items()}
    for key in ('higher','lower','all'):
        require(result['full'][key]==expected['paired'][
            'comparable_pairs' if key=='all' else key])
    return result


def audit(path):
    def pin():
        with path.open('rb') as f:
            require(file_digest(f,'sha256').hexdigest()==alt.PIN)
    pin()
    with path.open(encoding='utf-8-sig',newline='') as stream:
        cases, excluded, n = alt.collect(stream)
    pin()
    require(n==4147992 and sum(map(len,cases.values()))==303220 and len(cases)==4400)
    expected = json.loads((HERE/'joint169.json').read_bytes())['results']
    return {side:recount({o:c for o,c in cases.items() if alt.SPLIT[o%5]==side},
                         excluded, result['views']['full'])
            for side,result in expected.items()}


if __name__ == '__main__':
    require(sys.argv[2:] in ([],['--write']))
    result = audit(Path(sys.argv[1]))
    output = Path(__file__).with_suffix('.json')
    text = json.dumps(result,sort_keys=True,indent=2)+'\n'
    if sys.argv[2:]:
        with output.open('x',encoding='utf-8',newline='\n') as f:
            f.write(text)
    require(output.read_text(encoding='utf-8')==text)
    print(result)
