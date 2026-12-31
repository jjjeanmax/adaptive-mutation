"""Event-driven replay of application receipts. No process timings as inputs."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from forecast412 import (HERE, Counter, json, DAY, rows, pairs, ms, forecast, record, check,
                         Task, Receipt, sha256)
from phase_refresh412 import Refresh, UNCERTAIN, IDLE

ARMS=('early','once','events','dispatch','lag','forced')
DELAY=5


def program(a,b,lag,missing=''):
    # No execution endpoint, failure or command type enters this routine.
    key=Task('calls',a['chat'],a['claude_code'],a['reply'],'local',a['place'])
    nxt=key._replace(operation=b['place'])
    w=ms(b,'written')
    r=Refresh(key,nxt,w,lag=lag)
    events=[]
    for kind,row,column,task in (('start',a,'started',key),('finish',a,'answered',key),
                                  ('dispatch',b,'started',nxt)):
        v=ms(row,column)
        if v is not None and kind!=missing:
            events.append((v,kind,Receipt(task,v,v)))
    events.sort()
    packets={name:[] for name in ARMS}
    points=sorted({w}|{v for v,_,_ in events if v>=w})
    due=ms(b,'started')
    k=0
    for at in points:
        while k<len(events) and events[k][0]<=at:
            _,kind,event=events[k]
            r.observe(kind,event)
            k+=1
        # The result appears DELAY after this frozen input. No intervening
        # observation can affect it. Event and decision ticks are in ms.
        rev=r.poll(at+1)
        if at==w:
            packets['early'].append((at+DELAY,rev.forced.states))
        if at==due:
            packets['once'].append((at+DELAY,rev.current.states))
        for name,act in zip(ARMS[2:],rev[1:],strict=True):
            packets[name].append((at+DELAY,act.states))
    return packets


def timeline(data):
    previous={v['chat'] for v in data if v['day']<DAY}
    lag=json.loads((HERE/'seal412.json').read_bytes())['lag95_ms']
    for i,a,b in pairs(data):
        if b['day']==DAY and b['chat'] not in previous:
            yield i,a,b,[program(a,b,lag,miss) for miss in ('','start','finish')]


def seal(data):
    h=sha256()
    n=0
    for i,_,_,stream in timeline(data):
        h.update(json.dumps([i,stream],sort_keys=True,separators=(',',':')).encode())
        n+=1
    return dict(pairs=n,program=h.hexdigest(),delay_ms=DELAY)


if __name__=='__main__':
    data=rows(0)
    check(forecast(data)==json.loads((HERE/'seal412.json').read_bytes()))
    result=seal(data)
    record('seal412b.json',result)
    print(result)
