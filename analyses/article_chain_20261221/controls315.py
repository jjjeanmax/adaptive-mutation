"""Paired routine calls; no training or selection using the two blinded controls."""
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture315 as joint
from capture315 import p,x,check,NAMES
from score314b import add
import controls313 as local

LEGACY=('routine308.json','routine308b.json','records312.json')
LINKED=('routine313','routine313b','routine313c','routine314','routine315','routine315b')


def data():
    for name in LEGACY:
        yield from local.legacy(name)
    for n in LINKED:
        doc=json.loads((p.HERE/(n+'.json')).read_bytes())
        for g,obs,calls in local.current(doc):
            if obs!='complete' and n not in LINKED[:3]:
                continue
            yield n+'/'+g,obs,calls


def predict(calls,obs,trained):
    service=joint.Estimate(trained)
    check(calls[-1]['method']==0 and not calls[-1]['extra'])
    for row in calls[:-1]:
        t,m=row['start'],row['method']
        if row['extra'] and obs=='dropped':
            continue
        if not (row['extra'] and obs=='unknown'):
            service.call(t,m,True)
        service.returned(row['finish'],t,row['status'])
    return joint.OUT.unpack(service.call(calls[-1]['start'],0,True,True))


def run():
    doc=(p.HERE/'PLAN315.md').read_text('utf8')
    for n in ('CONTROL315.md','routine315.py','routine315.json',
              'CONTROL315B.md','routine315b.py','routine315b.json'):
        check(n+' '+sha256((p.HERE/n).read_bytes().replace(b'\r\n',b'\n')).hexdigest() in doc)
    trained=joint.models()
    ref=json.loads((p.HERE/'score314b.json').read_bytes())['controls']
    compare=defaultdict(lambda:defaultdict(Counter))
    errors=defaultdict(lambda:defaultdict(Counter))
    pairs=defaultdict(lambda:defaultdict(Counter))
    for group,obs,calls in data():
        packet=predict(calls,obs,trained)
        for tag in {group+'/'+obs,group.split('/')[0]+'/'+obs}:
            for i,name in enumerate(NAMES):
                v=packet[i]
                s=compare[tag][name]
                add(s,v,0)
                if v not in (0,6):
                    errors[tag][name][str(v)]+=1
                if i<4 and v!=6:
                    conf=packet[8+i]
                    s.update(single=1,confidence_1e4=conf,sq_1e8=(conf-int(v==0)*10000)**2)
                pairs[tag][name][f'{packet[i-i%4]}/{v}']+=1
    for tag,values in ref.items():
        for name,old in [('ms_shift','order'),('ms_shift_context','symmetric')]:
            check(all(compare[tag][name][k]==v for k,v in values[old].items()))
    for k,n in [('routine315',144),('routine315b',160)]:
        check(compare[k+'/complete'][NAMES[0]]['n']==n)
    files=['controls315.py','capture315.py','trained315.json','controls313.py','score314b.json',
           'PLAN315.md','CONTROL315.md','CONTROL315B.md','routine315.py','routine315b.py',
           *LEGACY,*(f+'.json' for f in LINKED)]
    result=dict(groups=compare,errors=errors,paired=pairs,pins={k:x.sha(p.HERE/k) for k in files})
    x.save(p.HERE/'controls315.json',result)


if __name__=='__main__':
    run()
