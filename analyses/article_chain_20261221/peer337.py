"""Passive cross-check of the two-denial example in message 43.

No network operations. Use the existing sealed 336B predictions as a
regression check. Reconstruct the trigger from contiguous previous reads,
including repeated identical verdicts, without consulting the test label.
"""
from pathlib import Path
from collections import Counter, defaultdict
from itertools import product
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336b as c
from capture336b import z,check,digest,cap,chain
HIST=Path("F:/claude-checks/review-20261230/m97/work/N1/hist.json")
OPS=dict(O='/session',D='/info',C='/items',X='/missing',H='/handoff',J='/relay',R='/relay/1')


def histories():
    def words(letters,n):
        return [''.join(s) for i in range(n+1) for s in product(letters,repeat=i)]
    small=words('DCX',2)
    heads=words('DX',4)+['O'+s for s in words('DCX',4)]
    heads+=['O'+s+'HJR'+t for s in small for t in small]
    return {s+'c'+t+'cO' for s in heads for t in ('','X','D')}


def rows(text,step):
    return [(0,'POST' if a in 'OHJ' else 'GET',None,OPS[a.upper()],
             401 if a=='c' else 404 if a=='X' else 200,None,None,1+i*step/1000)
            for i,a in enumerate(text)]


def replay(seq,fac,full=False):
    # The archive converter supplies one ideal, matching receipt per previous row.
    models={k:f() for k,f in fac.items() if full or k in ('VOPSN','evidence')}
    done=[]
    for frame in z.c.old_events(seq):
        event,sub,grants,result=frame
        q=event[1]
        answer={k:m.issue(event,subtype=sub) for k,m in models.items()}
        current=answer['VOPSN']
        check(all(1<=x<=63 for x in answer.values()))
        match=False
        if q.kind==chain.OPEN and current!=63:
            rev=[(denial,phase) for service,denial,phase in done if service==q.service]
            match=sum(x for x,y in rev)>=2 and any(y==2 for x,y in rev)
        check(answer['evidence']==(4 if match else current))
        answer['both']=5 if match else current
        yield answer
        for model in models.values():
            check(model.finish(q.token,authorizations=grants,ordinary=result) and not model.disabled)
        if q.method=='GET' and q.kind in (chain.CATALOG,chain.DESCRIBE,chain.UNMAPPED):
            done.append((q.service,result[0].status==401,current))
        else:
            done.clear()


def count(dst,q,a):
    dst.update(n=1,correct=a==1<<q,excluded=not a&(1<<q),multiple=bool(a&(1<<q) and a!=1<<q))


def schedules(group,lines,packets,fac,totals):
    phase=defaultdict(lambda:defaultdict(Counter))
    for j,line in enumerate(lines):
        answers=list(replay(z.inputs(line),fac))
        for k,m in (('VOPSN',c.BASE),('evidence','evidence')):
            check(bytes(a[k] for a in answers)==cap.unpack(packets[m][j]))
        for (_,q,_),a in zip(line,answers,strict=True):
            for k,y in a.items():
                count(phase[k][q],q,y)
    for k,bins in phase.items():
        check(len(bins)==6)
        dst=totals[group+'/'+k]
        dst.update(records=1,passed=all(5*x['correct']>=4*x['n'] and
                       20*x['excluded']<=x['n'] for x in bins.values()))
        dst.update(bins[2])


def audit():
    seal=json.loads(c.SEAL.read_bytes())
    check(digest(c.F)==seal['forecasts'] and c.pins()==seal['code'])
    fixed=json.loads(c.F.read_bytes())
    ref=z.factories(c.D)
    models=c.fac()
    fac={'V329':ref['physical/all'],'V329N':ref['physical/none'],'VOPSN':models[c.BASE],
         'evidence':models['evidence'],'chain':models['chain']}
    hist=histories()
    check(len(hist)==963)
    peer=json.loads(HIST.read_bytes())
    check(hist==set(peer))
    out=defaultdict(Counter)
    examples={}
    for s in sorted(hist):
        last=list(replay(rows(s,80),fac,True))[-1]
        check(all(peer[s][k]==''.join(str(i) for i in range(6) if last[k]&(1<<i)) for k in fac))
        for k,y in last.items():
            for q in (0,2):
                count(out[f'twin{q}/{k}'],q,y)
    # The long prefix ODCCDC is outside the 963-message enumeration.
    for s in ('XDXcDcO','ccO','ODCCDCccO','OCccO','ODCHJRccO'):
        last=list(replay(rows(s,80),fac,True))[-1]
        for step in (40,160):
            check(list(replay(rows(s,step),fac,True))[-1]==last)
        examples[s]=last
    for name,sections in c.more():
        for i in range(3):
            lines,_=c.varied(i,sections)
            schedules('varied',lines,fixed['varied'][name][f'{i}/0'],fac,out)
    for i,sections in z.sources(c.OLD):
        for d,step in product((1000,2000,4000),(50,125,300)):
            schedules('grid',z.grid(i,sections,d,step),fixed['grid'][f'{i}/{d}/{step}/0/0'],fac,out)
    return dict(examples=examples,counts=out,peer_sha256=digest(HIST),matched=len(hist)*len(fac))


if __name__=='__main__':
    data=audit()
    p=HERE/'peer337.json'
    if sys.argv[1:]==['--write']:
        with p.open('x',encoding='utf8',newline='\n') as f:
            f.write(json.dumps(data,sort_keys=True,indent=2)+'\n')
    check(data==json.loads(p.read_bytes()))
    print(data['matched'],data['counts']['varied/both'])
