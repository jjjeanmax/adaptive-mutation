"""Paired discordances after inspecting 343B, stratified by actual SQL selection."""
from collections import Counter
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
import sys
import zlib

HERE=Path(__file__).resolve().parent


def check(ok):
    if not ok:
        raise ValueError('check failed')


def tabulate(folder):
    seal=(folder/'seal.json').read_bytes()
    check(sha256(seal).hexdigest()==json.loads((HERE/'seal343b.json').read_bytes())['sha256'])
    for k,h in json.loads(seal)['files'].items():
        check(sha256((folder/k).read_bytes()).hexdigest()==h)
    j=json.loads(zlib.decompress((folder/'assignments.z').read_bytes()))['jobs']
    p=json.loads(zlib.decompress((folder/'predictions.z').read_bytes()))
    with closing(sqlite3.connect((folder/'actual.sqlite').as_uri()+'?mode=ro&immutable=1',uri=True)) as db:
        actual={i:(who,t) for i,who,t in db.execute('select run,who,beg from outcomes')}
    check(len(actual)==len(p)==len(j)==5120)
    counts=Counter()
    for i in range(0,len(j),8):
        if j[i]['tag']!='varied':
            continue
        indices={(j[r]['arm'],j[r]['member']):r for r in range(i,i+8)}
        check(len(indices)==8 and len({j[r]['pair'] for r in indices.values()})==1)
        if actual[indices['control',0]][0]==actual[indices['control',1]][0]:
            continue
        for metric in ('timely','strict','checked'):
            hits=[]
            for arm in ('simple','prefix','queue'):
                passed=True
                for m in range(2):
                    r,b=indices[arm,m],indices['control',m]
                    who,beg=actual[r]
                    check(who==actual[b][0] and p[r]['run']==r)
                    t=p[r]['checked' if metric=='checked' else 'registered']
                    passed &= (p[r]['decision']==[who] and 0<=t-p[r]['start']<=250_000_000 and t<beg
                              and (metric=='timely' or t-p[r]['start']<actual[b][1]-p[b]['start']))
                if passed:
                    hits.append(arm)
            counts[metric+'/'+('+'.join(hits) if hits else 'none')]+=1
    return counts


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    raw=(json.dumps(tabulate(Path(sys.argv[1])),sort_keys=True,indent=2)+'\n').encode()
    file=HERE/'pairs343b.json'
    if sys.argv[2:]:
        with file.open('xb') as f:
            f.write(raw)
    check(raw==file.read_bytes())
    print(raw.decode())
