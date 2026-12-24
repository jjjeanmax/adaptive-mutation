"""Compare the reported figures to the recorded counts. Run from this directory."""
import json
import re
from collections import Counter
from pathlib import Path


def read(name):
    return json.loads(Path(name+'.json').read_bytes())


if not __debug__:
    raise RuntimeError("Run without -O to verify tables")

p=Path('REPORT119.md').read_text(encoding='utf-8')
for file in ('REPORT119.md','BEFORE119.md','MATCHED119.md','RETURNS119.md','EXTERNAL119.md'):
    links=re.findall(r'\]\(([^)]+)\)',Path(file).read_text(encoding='utf-8'))
    for link in links:
        if not link.startswith('https:'):assert Path(link.split('#')[0]).is_file(),link
def parse(src):
    return [[z.strip().replace(' ','') for z in l.split('|')[1:-1]] for l in src.splitlines() if l.startswith('|') and not l.startswith('|---')]
def tab(r):return [int(z) for z in r]
rows=parse(p)
n=0
for i,m in enumerate(('single','bursts')):
    data=read(m+'119_result')
    result=data['measured']['results']
    for r in rows:
        if len(r)==9 and r[1] in result:
            if r[0]: mode=int(r[0]=='Серийные')
            if mode!=i:continue
            v=result[r[1]];g=v['grid'];u=g['total']
            assert tab(r[2:])==[sum(v['passed']),g['passed'],*[u.get(k,0) for k in ('correct','wrong','uncertain','absent')],v['alerts']['alarm']],r
            n+=1
    d=result['renew']
    for j,r in enumerate([r for r in rows if len(r)==6 and r[0].startswith('q')]):
        a=d['grid']['phase'][j];b=d['transitions'][j]
        assert tab([r[1],*[r[z].split('/')[i] for z in (2,3)],r[4],r[5].split('/')[i]])==[sum(a.values()),a['correct'],a['wrong'],b['n'],b['hit']],r
        n+=1
    for j,branch in enumerate(('interval','prior')):
        z=[z for t,_,z in data['calibration'] if t==branch]
        c=sum(map(Counter,z),Counter())
        row=[r for r in rows if len(r)==6 and r[1] in ('Интервальнаямодель','Предыдущийисходныйответ')][i*2+j]
        assert tab(row[2:])==[c['n'],c['correct'],c['score_sum'],sum(abs(v['score_sum']-1000000*v['correct']) for v in z)],row
        n+=1
prev=Path('BEFORE119.md').read_text(encoding='utf-8')
for j,r in enumerate([r for r in parse(prev) if len(r)==5 and r[1] in ('renew','current','agree','confirm')]):
    v=read('before119_result')['results']['q0_q'+('3' if j<4 else '5')][r[1]]
    for k,field in enumerate(('guaranteed','end_fresh','possible')):
        assert tab(r[k+2].split('/'))==[v['single']['both'][field],v['bursts']['both'][field],v['joint'][field]['both']]
    n+=1
for j,r in enumerate([r for r in parse(prev) if len(r)==7 and r[2] in ('renew','confirm')]):
    mode=('single','bursts')[(j//2 if j<4 else j)%2]
    v=read(mode+'119_drift')['method'][r[2]]['grid' if j<4 else 'http' if j<6 else 'legit_q0']
    assert tab(r[3:])==[v.get(s,0) for s in ('wrong','same_interval','obsolete','already_wrong')],r
    n+=1
for m,mode in enumerate(('single','bursts')):
    v=read(mode+'119_routine')
    start=p.split('### Возврат к штатной работе')[1].split('## Проверка баллов')[0]
    for j,row in enumerate(parse(start)[1:],1):
        x=v['total'] if j==6 else v['previous'][str(j)]
        assert tab([row[1],row[2].split('/')[m],row[3].split('/')[m]])==[x['n'],x['hit'],x['possible']]
        n+=1
assert n==58,n
print(n,'table rows or mode splits checked, 5 documents linked')
