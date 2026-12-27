"""После сбора. Граница на момент окончания прошлого сжатия, без выдачи следующего задания."""
from base64 import b64decode
import json
import sys
import zlib
import score246b2 as checks
from score246b2 import x,q,s

OUT=x.HERE/'overlap246b.json'


def audit():
    x.check(checks.result()==json.loads(checks.OUT.read_bytes()))
    data=json.loads(zlib.decompress(b64decode(q.DEST.read_bytes())))
    pairs=[(r['runs']['observed'],r['runs']['control']) for r in data['pairs']
           if r['kind']=='active']
    result={}
    for name,group in [('active',pairs),('active_both',[(a,b) for a,b in pairs
                         if checks.overlaps(a) and checks.overlaps(b)])]:
        def inside(a,b):
            return a['emit']-a['start']<b['previous_done']-b['start']
        def elapsed(a):
            return a['previous_done']-a['previous_begin']
        result[name]=dict(n=len(group),
            original=sum(inside(a,a) for a,b in group),
            control=sum(inside(a,b) for a,b in group),
            both=sum(inside(a,a) and inside(a,b) for a,b in group),
            single_both=sum(inside(a,a) and inside(a,b) and a['proposed'][0].bit_count()==1
                            for a,b in group),
            prior=s.table([elapsed(a) for a,b in group]),
            prior_control=s.table([elapsed(b) for a,b in group]),
            extra_time=s.table([elapsed(a)-elapsed(b) for a,b in group]))
    return dict(archive=x.digest(q.DEST),groups=result)


if __name__=='__main__':
    x.check(sys.argv[1:] in ([],['--write']))
    data=audit()
    if sys.argv[1:]:
        with OUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(data,f,indent=2,sort_keys=True)
            f.write('\n')
    else:
        x.check(data==json.loads(OUT.read_bytes()))
    print('Проверено групп',len(data['groups']),'SHA-256',x.digest(OUT))
