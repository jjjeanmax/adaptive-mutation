"""Reproduce the shortlist, never treat database categories as phase labels."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys

HERE=Path(__file__).resolve().parent
PIN='823525b0395e1dad3cf8269d75d6b4912f3686e07e059b9982537c019e08e32a'


def norm(text):
    return re.sub('[^a-z0-9]','',text.lower())


def examine(data):
    if hashlib.sha256(data).hexdigest()!=PIN:
        raise ValueError('different snapshot')
    snapshot=json.loads(data)
    rows=snapshot['incidents']
    def confirmed(r):
        return r['status']=='confirmed'
    def model(r):
        return r['actor']=='model'
    def agentic(r):
        return 'agentic' in r.get('tags',[])
    def reach(r):
        return r['assessment']['reach']['level'] in ('deployed','breakout')
    def behavior(r):
        return bool(set(r['behaviors']) & {'unauthorized-access','unauthorized-disclosure'})
    def primary(r):
        return [s for s in r['sources'] if s['kind']=='primary']
    def affected(r):
        return {norm(o['id']) for o in r.get('organizations',[]) if o['role']=='affected'}-{''}
    def matches(r):
        return any(norm(s['publisher']) in affected(r) for s in primary(r))
    counts={'all':len(rows)}
    part=rows
    for criterion in (confirmed,model,agentic,reach,behavior):
        part=list(filter(criterion,part))
        counts[criterion.__name__]=len(part)
    wide=[r for r in rows if agentic(r) and reach(r) and behavior(r)]
    possible=[r for r in wide if confirmed(r)]
    urls={}
    for r in possible:
        for s in primary(r):
            urls.setdefault(s['url'],set()).add(r['id'])
    return dict(sha256=PIN,generated=snapshot['generated'],funnel=counts,
                review=Counter(r['record']['review_status'] for r in rows),
                reach=Counter(r['assessment']['reach']['level'] for r in part),
                primary=sum(bool(primary(r)) for r in part),
                affected=sum(bool(affected(r)) for r in part),
                hits=sorted(r['id'] for r in part if matches(r)),
                wider=len(wide),confirmed=len(possible),
                by_actor=Counter(r['actor'] for r in possible),
                wider_hits=sorted(r['id'] for r in possible if matches(r)),
                common_primary=sorted([sorted(ids) for ids in urls.values() if len(ids)>1]))


if __name__=='__main__':
    source=Path(sys.argv[1]) if len(sys.argv)>1 else Path('G:/dissertation/Lab02/series353/AID.json')
    result=examine(source.read_bytes())
    raw=(json.dumps(result,sort_keys=True,indent=2)+'\n').encode()
    file=HERE/'external353.json'
    if not file.exists():
        with file.open('xb') as f:
            f.write(raw)
    if file.read_bytes()!=raw:
        raise ValueError('different aggregate')
    print(result)
