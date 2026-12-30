"""Replay before the label join. No delays or strategy signals enter Observed."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score351c as source
from score351c import h,verify
import phase_request_observed_kind as kind

OUT=Path('G:/dissertation/Lab02/series353/kind.z')
SEAL=HERE/'seal353d.json'
RULES=('base','now','past','both')


def digest(data):
    return sha256(data).hexdigest()


def pins():
    paths=[HERE/x for x in ('PLAN353D.md','capture353d.py','score353d.py',
                              'seal351c.json','results351c.json')]+[Path(kind.__file__)]
    return dict(base=h.pins(),changes={f.name:digest(f.read_bytes()) for f in paths})


def save(path,data):
    if path.exists():
        verify(path.read_bytes()==data)
    else:
        with path.open('xb') as f:
            f.write(data)


def replay(model,views,rows,events):
    a=kind.Observed(model)
    b=kind.Observed(model)
    forecasts=[]
    last=None
    for j,(item,x,y) in enumerate(zip(views,rows,events,strict=True)):
        op,method,visible,drop=item
        n,begin,put,ready,posted,m,w,back,code,number,end=x
        v,arrival,checked,reg,start,done,value,total,reply,tick=y
        verify(n==v==j and (last is None or last<=begin))
        verify(begin<=ready<=posted<=put<=back<=end and begin<=arrival<=checked<=reg<=start<=done<=back)
        verify((value==m|(w<<6) and ready<=tick<=reg and tick>0) or value==tick==0)
        base=a.open(j,method,visible)
        past=b.open(j,method,visible)
        verify(base==(m,w))
        # op represents byte 8 of the scenario packet, validated at receipt.
        # The early listener's own body isn't separately archived.
        now=a.preview(j,op) if value else base
        both=b.preview(j,op) if value else past
        forecasts.append([p[1] for p in (base,now,past,both)])
        verify(total==number and code==reply)
        a.close(j,None if drop else code)
        b.close(j,None if drop else code,confirmed=op)
        last=end
    return forecasts


def run():
    verify(OUT.parent.resolve(strict=True).drive.upper()=='G:')
    seal=json.loads((HERE/'seal351c.json').read_bytes())['setup']
    before=pins()
    sent,seen=source.load()
    verify(digest(h.b.DLL.read_bytes())==seal['dll'])
    model=h.Trie(h.b.DLL,*h.t.inputs())
    verify(model.nodes==seal['nodes'])
    out=[]
    for (i,arm,mode,group),(j,a,v,lines),(k,b,z,obs) in zip(h.cases(),sent,seen,strict=True):
        verify(i==j==k and arm==a==b and mode==v==z)
        if arm!='before':
            continue
        forecasts=[]
        for lane,(plan,rows,events) in enumerate(zip(group,lines,obs,strict=True)):
            views=h.view(i,lane,mode,[op for op,_,_ in plan])
            forecasts.append(replay(model,views,rows,events))
        out.append([i,mode,forecasts])
    verify(len(out)==80 and pins()==before)
    raw=zlib.compress(json.dumps(out,separators=(',',':')).encode())
    save(OUT,raw)
    save(SEAL,(json.dumps(dict(inputs=before,sha256=digest(raw)),sort_keys=True,indent=2)+'\n').encode())
    print(digest(raw))


if __name__=='__main__':
    run()
