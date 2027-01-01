"""Audit 467c / exploratory 467d aggregates without local traces or network."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, numbers, require


def read(name, digest):
    raw = (HERE/name).read_text(encoding='utf8')
    require(sha256(raw.encode()).hexdigest()==digest,name)
    return json.loads(raw)


RULES = ('open','copy','hold','direct','suffix','binary','six','no_codes')
GROUPS = ('archive','short','long','retry')


def assertions(d):
    require(d['seal']['blocks']==312 and tuple(d['seal']['rules'])==RULES,'plan')
    require(len(d['targets'])==len(d['pairs'])==64 and len(d['elapsed'])==32,'coverage')
    for r in RULES:
        for group in GROUPS:
            k = f'{group}/{r}/'
            calls = sum((Counter(v) for key,v in d['by'].items() if key.startswith(k)),Counter())
            require(calls['n']==dict(archive=168686,short=384,long=768,retry=960)[group],k)
            t = d['elapsed'][k[:-1]]
            require(t['n']==calls['requests'] and 0<=t['p50']<=t['p95']<=t['peak'],k)
            for q in (0,5):
                tag = k+'q'+str(q)
                a = d['targets'][tag]
                b = d['by'][tag]
                c = d['pairs'][tag]
                six = d['targets'][f'{group}/six/q{q}']
                n,m,total = ((216,6386,6388) if q==0 else (36,1226,1231)) if group=='archive' else (
                    32,128 if group=='retry' else 32,128 if group=='retry' else 32)
                require(numbers(a,'n requests')==(n,m) and b['requests']==total,tag)
                require(a['lost']+a['kept']==m and 0<=b['blocked']-a['lost']<=total-m,tag)
                require(0<=a['all_before']<=a['first_before']<=a['first_lost']<=n,tag)
                require(a['first_before']<=a['before']<=a['pair']<=a['lost'],tag)
                require(0<=a['good']<=n and 0<=a['later']<=a['first_lost'],tag)
                if q==5:
                    require(a['first_lost']-a['later']==a['good'],tag)
                    require(a['all_before']<=a['good'] and n-a['good']<=a['kept'],tag)
                else:
                    require(a['first_lost']<=n-a['good']<=a['lost'],tag)
                require(c['n']==n and c['up']+c['down']<=n and
                        c['up']-c['down']==six['good']-a['good'],tag)
                if group!='archive':
                    twin = d['targets'][k+'q'+str(5-q)]
                    require(a['lost']==twin['lost'] and a['good']+twin['good']<=n,tag)
            for label,record in d['by'].items():
                if label.startswith(k):
                    x = record
                    require(x['strict']<=x['pair']<=x['local']<=x['h']<=x['n']-x['e'],label)
                    require(x['blocked']<=x['requests']<=x['n'],label)
    expected=[(0,216,0),(0,216,0),(36,0,1226),(0,216,1160),
              (34,216,1224),(0,185,1161),(36,215,1226),(36,216,1226)]
    for r,row in zip(RULES,expected,strict=True):
        t = d['targets'][f'archive/{r}/q5']
        require((t['good'],d['targets'][f'archive/{r}/q0']['good'],t['lost'])==row,r)
    require(numbers(d['targets']['archive/six/q5'],'pair before all_before')==(1222,79,1),'early')
    require(d['targets']['archive/suffix/q5']['later']==2,'retry count')
    require([d['targets'][f'{g}/six/q5']['good'] for g in GROUPS[1:]]==[0,32,32],'matched')
    print('467c receiver, all attempts per session, task pairs and deadlines verified')


def compare(d, extra):
    require(len(extra['by'])==72 and len(extra['pairs'])==48,'467d size')
    for g in GROUPS:
        for m in ('full','fifth','none'):
            for q in (0,5):
                for r in ('prior','six','suffix'):
                    key=f'{g}/{m}/{r}/q{q}'
                    x=extra['by'][key]
                    y=extra['by'][f'{g}/{m}/six/q{q}']
                    base='no_codes' if m=='none' and r=='six' else r
                    if r=='suffix' or r=='six' and m!='fifth':
                        fields='n requests lost good first_lost'
                        require(numbers(x,fields)==numbers(d['targets'][f'{g}/{base}/q{q}'],fields),key)
                    require(x['n']==y['n'] and x['requests']==y['requests'],key)
                    if g!='archive':
                        require(x['lost']==extra['by'][f'{g}/{m}/{r}/q{5-q}']['lost'],key)
                    if r!='six':
                        z=extra['pairs'][key]
                        require(z['up']-z['down']==y['good']-x['good'] and
                                z['up']+z['down']<=x['changed'],key)
    for m,p,u in [('full',36,213),('fifth',36,215),('none',0,216)]:
        require(tuple(extra['by'][f'archive/{m}/prior/q{q}']['good'] for q in (5,0))==(p,u),m)
    print('467d direct preparation and feedback totals verified')


if __name__=='__main__':
    d=source('467c','67a9785468df2d4e69911faac54fc5ae2b3c8e46','source',
             ('capture467.py','@phase_pending467b.py','@phase_scope467.py'))
    require(d==read('results467c.json','66f750154f8ea3de8c590cdffe0bde278b8c82ed2519ed235f0d9df20b7f65be'),'467c')
    assertions(d)
    compare(d,read('results467d.json','858999765590268e4c6cb98dca2f54443d086f4917d49569d03c2b0bcd857f82'))
