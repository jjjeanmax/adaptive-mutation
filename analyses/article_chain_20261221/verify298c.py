"""Independent arithmetic and integrity checks for the public 298B/C packets.

Phase truth from R08B is not in this checkout. Only score298c.py with the
original data can check the absolute number of correct answers.
"""
import base64
from collections import Counter
import hashlib
import itertools
import json
from pathlib import Path
import zlib

HERE = Path(__file__).resolve().parent


def check(value):
    if not value:
        raise ValueError('inconsistent 298B/C result')


def load(name, pin):
    raw = (HERE/name).read_bytes().replace(b'\r\n',b'\n')
    check(hashlib.sha256(raw).hexdigest()==pin)
    return json.loads(raw)


def unpack(entry, width):
    n, encoded, digest = entry
    raw = zlib.decompress(base64.b64decode(encoded,validate=True))
    check(hashlib.sha256(raw).hexdigest()==digest and len(raw)==width*n)
    return [raw[i::width] for i in range(width)]


def verify():
    ref = load('controls298b.json','2c86985d6f513a37ca3949a4ef695b5e3724c43b22e2ad6ddd0e1314b31d676c')
    doc = load('forecasts298c.json','d529c73824b6a56a9469e5c693bb2ef3e58b13c7833abbef08fbcb6f8986f78f')
    old = load('forecasts294.json','125b15229180f09379b6d30c1e673272eaf09acbf5e5bcfacd93551aadf99e80')
    stats = load('scores298c.json','ac087a6a89dbb1d6a09cbfcbf7e2e32deb50fd3b1e4bddbda5b95241bf85ca55')
    check(not doc['stopped'] and not stats['stopped'] and not stats['changed'])
    check(len(doc['archive'])==588 and doc['archive'].keys()==old['archive'].keys())
    n = 0
    for name,item in doc['archive'].items():
        baseline = unpack(old['archive'][name],6)[0]
        check(unpack(item,4)==[baseline]*4)
        n+=len(baseline)
    check(n==298312)
    check(len(stats['conditions'])==98)
    for x in stats['conditions'].values():
        for key in ('stats','by_phase'):
            check(all(v==x[key]['base'] for v in x[key].values()))
    check(set(doc['pauses'])=={'%d/%d/%d'%p for p in itertools.product(
        (251,500,1000,5000),(1,125,250,251),range(3))})
    yes, bad, wide = [1]*4, [2]*4, [2,11,11,1]
    for key,v in doc['pauses'].items():
        check(v==([yes]*3 if key.split('/')[1]=='251' else [yes,bad,wide]))
    orders = {''.join(s) for s in itertools.permutations('AAABB')}
    cases = set(itertools.product(orders,(2,4,5),(2,4,5),
                              (4000000,25000000,40000000,62500000,63000000)))
    counts = Counter()
    for i,rec in enumerate(ref['rows']):
        cases.remove(tuple(rec[:4]))
        order,x,y,step = rec[:4]
        gap = (4+order.index('A'))*step
        indices = [j for j,t in enumerate(order) if t=='A']
        for k,mode in enumerate(('exact','opened','missing')):
            rows = doc['control'][mode][i]
            check(len(rows)==len(rec[4+k])==5)
            for before,(base,opened,partial,forced) in zip(rec[4+k],rows):
                check(before[0]==base==before[2])
                counts[mode,'hits']+=before[1]
                for name,val in zip(doc['arms'],(base,opened,partial,forced)):
                    counts[mode,name,'excluded']+=int(val&1==0)
                    counts[mode,name,'correct']+=int(val==1)
            a = [rows[j] for j in indices]
            if mode=='exact':
                check(a==[[63]*4,bad,[2,2,11,2]])
            if mode=='missing':
                check(a==[[63]*4]*3)
            if mode=='opened':
                check(a==([yes,bad,wide] if gap>250000000 else [yes]*3))
                counts['delay',step]+=int(a[-1]==wide)
    check(not cases)
    for mode in ('exact','opened','missing'):
        check(counts[mode,'hits']==(0 if mode=='missing' else 16))
        for name,val in stats['control'][mode]['all'].items():
            for field in ('excluded','correct'):
                check(val[field]==counts[mode,name,field])
    check(counts['delay',62500000]==36 and counts['delay',63000000]==90)
    print('OK 450 schedules, 3 views, 48 delay cases, 588 archive streams,',n,'outputs')


if __name__=='__main__':
    verify()
