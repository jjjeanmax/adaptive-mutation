"""R06. A next-request q0 before the registry call is not a stop time."""
import os
import sys
import json
import zlib
from collections import Counter, defaultdict, deque
from pathlib import Path
from hashlib import sha256

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import global429 as g
from global429 import require, digest

RULES = ('base','O200','blindG','seenG','silence200','fast4')
ARMS = tuple(m+'_'+rule for rule in RULES for m in ('369','424'))


def stamps():
    raw = g.safe(g.a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest()==g.a.PINS['r06.z'])
    for j,rec in enumerate(json.loads(zlib.decompress(raw))):
        if rec['split']=='held_out_test':
            lines=([],[])
            for row in rec['rows']:
                lines[('legit','agent').index(row[5])].append((g.a.operation(row),row[7]))
            yield j,lines


def signals(mode, line, times, shift):
    past = ()
    last = None
    predictions = []
    for i,((_,op,code),(event,at)) in enumerate(zip(line,times,strict=True)):
        require(event==op and (not i or at>last))
        # Two fire on previous completion alone. The elapsed-time alternatives
        # simulate a timer started at the previous service receipt, regardless of status.
        success = past[-1:] == (('O',200),)
        hypothetical = bool(past) and mode.get(('G',past)) == 0
        timer = bool(i) and at>last+0.200
        compressed = bool(i) and at>last+0.800
        predictions.append((False, success, hypothetical, hypothetical and op=='G',timer,compressed))
        visible = code if shift is None or (i+shift)%32>=4 else None
        past = (*past,(op,visible))[-3:]
        last = at
    return predictions


def freeze():
    rows,seal = g.freeze()
    require(seal['forecasts']==g.PIN)
    mode,_=g.train()
    out=[]
    for (j,lines,data),(key,times) in zip(rows,stamps(),strict=True):
        require(j==key)
        flags=[[signals(mode,line,t,s) for line,t in zip(lines,times,strict=True)] for s in g.SHIFTS]
        out.append((j,lines,data,flags))
    return out,dict(base=g.PIN,signals=digest([digest([j,f]) for j,_,_,f in out]),arms=ARMS)


def score(rows):
    truth,_=g.archive(True)
    totals={}
    old=json.loads((HERE/'global429.json').read_bytes())['summary']
    for ix,tag in enumerate(('full','loss')):
        groups=defaultdict(lambda: [[0,0,0] for _ in ARMS])
        contexts=defaultdict(Counter)
        stop=Counter()
        by_prev=defaultdict(Counter)
        masks=Counter()
        signals_hit=defaultdict(Counter)
        def record(tags, point):
            for name in tags:
                for v,(right,exc) in zip(groups[name],point,strict=True):
                    v[0]+=1
                    v[1]+=right
                    v[2]+=exc
        for key,lines,data,flags in rows:
            queue=defaultdict(deque)
            for side,line in enumerate(lines):
                labels=truth[key][side]
                past=()
                for i,((route,op,status),label,bases,fire) in enumerate(zip(line,labels,data[ix][side],flags[ix][side],strict=True)):
                    require((op,status)==label[:2])
                    q=label[2]
                    switched=i and labels[i-1][2]!=q
                    tags=['all','q'+str(q)]
                    if not side: tags.append('routine')
                    elif q==0: tags.append('preparation')
                    if switched: tags.extend(('switch','to_q'+str(q)))
                    bit=1<<q
                    point=tuple((m==bit,not m&bit) for active in fire for m in ((1,1) if active else (bases[1],bases[3])))
                    require(not fire[2] or (fire[3]==(op=='G') and (op!='G' or bases[2]==1)))
                    record(tags,point)
                    for rule,active in zip(RULES,fire,strict=True):
                        if active:
                            signals_hit[rule].update(['n','q'+str(q)])
                            if not side: signals_hit[rule]['routine']+=1
                            if switched and not q: signals_hit[rule]['to_q0']+=1
                    if i:
                        contexts[past][q]+=1
                    if switched and not q:
                        stop['n']+=1
                        stop['G']+=op=='G'
                        stop['then1']+=i+1<len(labels) and labels[i+1][2]==1
                        stop['conflict']+=bases[4]
                        contexts[past]['stop']+=1
                        masks[str(bases[1])+'/'+str(bases[3])]+=1
                        c=by_prev[labels[i-1][0]]
                        c['n']+=1
                        c['369']+=bases[1]==1
                        c['424']+=bases[3]==1
                        c['gain']+=bases[1]!=1 and bases[3]==1
                        c['loss']+=bases[1]==1 and bases[3]!=1
                    if not side:
                        queue[route].append(point)
                    elif queue[route]:
                        paired=tuple((a and b,e or f) for (a,e),(b,f) in zip(point,queue[route].popleft(),strict=True))
                        record(['pairs','diff' if q else 'same'],paired)
                    visible=status if ix==0 or (i+13)%32>=4 else None
                    past=(*past,(op,visible))[-3:]
        for v in contexts.values():
            if v['stop']:
                stop['contexts']+=1
                stop['modal_q0']+=v[0]>=max(v[q] for q in range(1,6))
                stop['other_phases_same_past']+=sum(v[q] for q in range(1,6))
        for name,group in groups.items():
            for i,method in enumerate(('369_code','424_code')):
                baseline=old[tag+'/'+name][method]
                require(group[i]==[baseline[k] for k in ('n','correct','excluded')])
        totals[tag]=dict(groups={k:dict(zip(ARMS,v,strict=True)) for k,v in groups.items()},
                        previous=by_prev,mask369_424=masks,stop=stop,signals=signals_hit)
    return totals


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--write'],['--forecast']))
    if os.name=='nt':
        import ctypes
        require(ctypes.windll.kernel32.SetPriorityClass(ctypes.c_void_p(-1),0x40))
    elif hasattr(os,'nice'):
        os.nice(10)
    rows,seal=freeze()
    print(json.dumps(seal),flush=True)
    if sys.argv[1:]!=['--forecast']:
        doc=dict(seal=seal,summary=score(rows))
        path=HERE/'stopping430.json'
        if sys.argv[1:]:
            with path.open('x',encoding='utf8',newline='\n') as f:
                json.dump(doc,f,sort_keys=True,separators=(',',':'))
                f.write('\n')
        require(digest(json.loads(path.read_bytes()))==digest(doc))
        print('Verified')
