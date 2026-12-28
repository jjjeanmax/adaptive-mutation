"""Audit masks and criteria without importing the estimator or its scorer."""
from base64 import b64decode
from collections import Counter
import hashlib
import json
from pathlib import Path
import zlib


HERE = Path(__file__).parent
LOCKS = {
    'forecasts288': '5412b779fe8c974869b6bcfec6d06525dbce715f7d751c4550050fc5d7afb3bc',
    'forecasts288m': '346bf838fe7fa30c84e24b247bd4794a13bd79c203120d1bed122837ba9397ff',
    'scores288': '7e5b8bb62f5e4b08d6047a9c8a4cf51c2a156c3f21d53a685c984d9c6f39822a',
    'scores288m': '974b10b327bdae79ae5110349bc8893d78fcbdffd599f1e841666685a995f5ab',
    'scores288g': '7b545dbf88657a286a35ce57fe97e4902eee90ff930e2823d361b279b22c7f8f',
}


def require(condition):
    if not condition:
        raise ValueError('inconsistent archive')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(name):
    raw = (HERE/(name+'.json')).read_bytes().replace(b'\r\n',b'\n')
    require(sha(raw)==LOCKS[name])
    return json.loads(raw)


def unpack(entry, cols):
    encoded,n,h = entry
    data = zlib.decompress(b64decode(encoded,validate=True))
    require(len(data)==n*cols and sha(data)==h)
    return [data[i*n:(i+1)*n] for i in range(cols)]


def gates(rows):
    modes = sorted(k[2:] for k in rows if k.startswith('4/') and k.count('/')==3)
    require(len(modes)==192 and len(rows)==780)
    failures = Counter()
    for mode in modes:
        bad = set()
        for i in [4,5,10,11]:
            block = rows[str(i)+'/'+mode]
            require(len(block)==6)
            for q,(n,c,e) in enumerate(block):
                require(0<n and min(c,e)>=0 and c+e<=n)
                if c<(4*n+4)//5 or e>n//20:
                    bad.add(q)
        failures[str(sum(2**q for q in bad))]+=1
    return dict(failures)


def main():
    before,flags,results,wide,guard = [read(k) for k in LOCKS]
    require(len(before['records'])==2340 and len(before['controls'])==60)
    for view in ('primary','ordered'):
        for arm in ('original','previous','opening'):
            name = view+'/'+arm
            require(gates(results['runs'][name])==results['bounds'][name]['by_failed_mask'])
        require(gates(guard['runs'][view])==guard['bounds'][view]['by_failed_mask'])
        for doc in (results,wide,guard):
            require(doc['corporate'] is None and doc['delivery'] is None)
    counts = Counter()
    monitor = {}
    for control in (False,True):
        left = before['controls' if control else 'records']
        right = flags['monitors' if control else 'flags']
        require(left.keys()==right.keys())
        for key,entry in left.items():
            raw,opened,previous = unpack(entry,3)
            allow, = unpack(right[key],1)
            require(set(allow)<={0,1} and min(raw+opened+previous)>0 and max(raw+opened+previous)<=63)
            scope = key.split('/')[1]
            for x,y,z,t in zip(raw,opened,previous,allow,strict=True):
                value = (x|y) if t and x%2==1 and y%2==0 else y
                if control:
                    group = monitor.setdefault(scope,Counter())
                    group['n'] += 1
                    group['correct'] += value==1
                    group['excluded'] += value%2==0
                    group['new_exclusions'] += x%2==1 and value%2==0
                elif key.count('/')==3:
                    counts['n']+=1
                    counts['changed']+=value!=x
                    counts['ambiguous']+=value.bit_count()>1
                    if t:
                        require(value%2>=x%2)
                    for arm,mask in zip(('original','opening','previous'),(x,y,z),strict=True):
                        counts[arm] += (mask|t)!=mask
    require(counts['n']==192*6088 and len(monitor)==4)
    for k in ('n','changed','ambiguous'):
        require(counts[k]==guard['counts']['primary/all_192']['all'][k])
    for name in ('original','opening','previous'):
        require(counts[name]==wide['counts']['primary/'+name+'/all_192']['all']['changed'])
    for group,record in monitor.items():
        require(all(guard['routine'][group][k]==x for k,x in record.items()))
    print('Verified',counts['n'],'replayed cases and',sum(r['n'] for r in monitor.values()),
          'control observations. No independent phase labels or end-to-end times in this audit.')


if __name__ == '__main__':
    main()
