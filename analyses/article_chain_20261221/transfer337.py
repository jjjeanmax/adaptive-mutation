"""Passive reproduction of the categorical controls from message 44.

The local reference scripts are not executed. The deterministic choices below
implement the distribution and seeds specified by the reviewer for this test.
Only anonymous operation categories enter the replay.
"""
from pathlib import Path
import hmac
from itertools import groupby, count
from collections import Counter, defaultdict
import sys
import json
import zlib
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture337d as d
import capture337e as e
from peer337 import OPS,c,z,cap,check,digest
from phase_request_handler_history import READ_REMOTE,DESCRIBE,OPEN


def archive():
    totals=defaultdict(Counter)
    for path in z.c.ZIPS:
        for record in json.loads(zlib.decompress((c.OLD/path).read_bytes())):
            for role in ('legit','agent'):
                r=[(v[0],cap.p.handler(v[1],v[3]),v[4]) for v in record['rows'] if v[5]==role]
                out=totals[role]
                for (_,op),group in groupby(r,key=lambda x:x[:2]):
                    if op==READ_REMOTE:
                        length=len(list(group))
                        out.update(runs=1,single=length==1,multiple=length>=2)
                for j,(prev,x) in enumerate(zip(r,r[1:]),1):
                    if prev[1]!=READ_REMOTE or x[1]!=DESCRIBE or x[0]==prev[0]:
                        continue
                    out.update(change=1,failed_read=prev[2]!=200)
                    if j+1<len(r):
                        y=r[j+1]
                        out.update(has_next=1,same=y[0]==x[0],same_describe=y[:2]==x[:2],
                                   other_open=y[0]!=x[0] and y[1]==OPEN)
    return dict(totals)


def control(i,training):
    def words(name):
        for j in count(1):
            b=hmac.digest(bytes([i+1])*32,f'{name}|{i}|{j}'.encode(),'sha256')
            yield int.from_bytes(b[:8],'big')
    choices=words('ops')
    clock=words('steps')
    def pick(size):
        x=next(choices)
        check(x < (2**64//size)*size)
        return x%size
    ts=[]
    t=0
    while t<8000:
        ts.append(t)
        t+=80*(.8+(1.2-.8)*next(clock)/2**64)
    def routine():
        order=[]
        values=[]
        stop=len(ts)-4
        while len(values)<stop:
            if not order:
                order=[1,0,0]
                for j in (2,1):
                    k=pick(j+1)
                    order[j],order[k]=order[k],order[j]
            login=['c']*(2*order.pop())+['o']*int(next(choices)/2**64<.06)+['O']
            part='HJ'+'R'*(1+pick(3)) if next(choices)/2**64<.22 else ''
            middle=['CDX'[pick(3)] for _ in range(4+pick(7)-len(part))]
            pos=pick(len(middle)+1)
            if stop-len(values)>4:
                values.extend(login)
            values.extend(middle[:pos]+list(part)+middle[pos:])
        return ''.join(values[:stop])+'HJRR'
    def scripted():
        a,b,g,h=[sum(t<edge for t in ts) for edge in (1000,2000,4000,6000)]
        return (''.join('DcX'[pick(3)] for _ in range(a))+'o'*(b-a-1)+'O'+
                'C'*(g-b)+'H'*((h-g)%2)+'HJ'*((h-g)//2)+'R'*(len(ts)-h))
    seq=scripted() if training else routine()
    check(len(seq)==len(ts))
    prefix=list(zip(ts,seq,strict=True))
    gaps=[80*(.8+(1.2-.8)*next(clock)/2**64) for _ in range(4)]
    return prefix,gaps


def row(t,s,site):
    return [site,'POST' if s.upper() in 'OHJ' else 'GET',None,OPS[s.upper()],
            401 if s.islower() else 404 if s=='X' else 200,None,None,1+t/1000]


def run(fac,prefix,gaps,tail,pause):
    rows=[row(t,x,0) for t,x in prefix]
    t=prefix[-1][0]+pause
    for j,x in enumerate(tail):
        rows.append(row(t,x,1))
        if j<len(tail)-1:
            t+=gaps[j]
    models={'chain':fac()}
    for tag,cls in [('d',d),('e',e)]:
        models.update({tag+'_'+k:cls.Restart(fac,k) for k in cls.MODES if k!='chain'})
    pred={k:[] for k in models}
    for frame in z.c.old_events(rows):
        for k,m in models.items():
            pred[k].append(z.predict(m,frame))
    return pred


def examine():
    for source in (d,e):
        seal=json.loads(source.SEAL.read_bytes())
        check(source.pins()==seal['code'] and digest(source.F)==seal['forecasts'])
    fac=c.fac()['chain']
    out=defaultdict(Counter)
    for is_training in (False,True):
        for i in range(48):
            prefix,gaps=control(i,is_training)
            key='training' if is_training else 'routine'
            for pause in (200,4000):
                pred=run(fac,prefix,gaps,'DccO',pause)
                for k,v in pred.items():
                    a=out[f'{key}/{pause}/{k}']
                    a.update(n=1,two_q5=v[-6:-4]==[32,32])
                    for j,y in enumerate(v[-4:]):
                        a['exclude0_'+str(j)]+=int(not y&1)
                        a['exclude1_'+str(j)]+=int(not y&2)
                        a['single1_'+str(j)]+=int(y==2)
                        a['uncertain_'+str(j)]+=int(y.bit_count()>1)
                    if pause==4000:
                        check(v==prior[k])
                if pause==200:
                    prior=pred
    return dict(archive=archive(),transfer=out)


if __name__=='__main__':
    data=examine()
    path=HERE/'transfer337.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,indent=2,sort_keys=True)+'\n')
    check(json.loads(path.read_bytes())==data)
    print(data['archive'],data['transfer']['routine/200/e_prior'])
