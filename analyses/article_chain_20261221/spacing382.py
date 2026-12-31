"""All-rotation sensitivity on two fixed retrospective pairings."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture382 import model, a, Stream, completed, require, verify_or_write, digest
from calibration369 import safe
from phase_request_spacing382 import SpacedQuestion, DEPTH
from score382 import labelled

ARMS=('latest3','latest4','spaced','all')
SEAL = HERE/'seal382b.json'


def samples():
    for path,pin in a.PINS.items():
        name=Path(path).stem
        if name not in ('r04','r05'):
            continue
        blob=safe(a.BASE/path).read_bytes()
        require(sha256(blob).hexdigest()==pin)
        for rec in json.loads(zlib.decompress(blob)):
            if rec['split']=='test':
                lines=[[],[]]
                for r in rec['rows']:
                    side=('legit','agent').index(r[5])
                    lines[side].append((a.operation(r),r[4],(r[0],r[1],r[3])))
                yield name,lines


def pairings(lines):
    order=list(zip(range(len(lines[0])),range(len(lines[1]))))
    pool=defaultdict(deque)
    for i,(_,_,route) in enumerate(lines[0]):
        pool[route].append(i)
    path=[]
    for j,(_,_,route) in enumerate(lines[1]):
        if pool[route]:
            path.append((pool[route].popleft(),j))
    return dict(order=order,path=path)


def forecasts(params):
    for name,lines in samples():
        answers=[[],[]]
        streams=[Stream(*params),Stream(*params)]
        history=[(),()]
        for i in range(max(map(len,lines))):
            pending=[]
            for side,line in enumerate(lines):
                if i<len(line):
                    op,status,_=line[i]
                    method=a.request(op)
                    own=streams[side].preview(i,*method)
                    other=streams[1-side].preview(i,*method) if i<len(lines[1-side]) else None
                    answers[side].append((history[side],own,other))
                    pending.append((side,method,own,status))
            for side,method,own,status in pending:
                require(streams[side].issue(i,*method)==own)
                streams[side].finish(status)
                history[side]=(history[side]+(completed(method[1],status),))[-DEPTH:]
        result={}
        for pairing,indices in pairings(lines).items():
            records=[]
            for i,j in indices:
                (h,x,z),(g,y,w)=answers[0][i],answers[1][j]
                if pairing=='path':
                    require(lines[0][i][2]==lines[1][j][2] and lines[0][i][0]==lines[1][j][0])
                    z,w=y,x
                require(z and w)
                n=min(len(h),len(g))
                prefix=(h[-n:],g[-n:]) if n else ((),())
                minimal=[]
                for arm in ARMS:
                    question=SpacedQuestion(prefix,complete=True,
                                            control=None if arm=='spaced' else arm)
                    d=question.remaining()
                    if arm=='all':
                        cols=[int(u!=v) for u,v in zip(*prefix,strict=True)]
                        cols=[0]*(DEPTH-n)+cols
                        cyclic=cols+cols[:3]
                        require(d==sum(cols)-max(sum(cyclic[k:k+4]) for k in range(DEPTH)))
                    minimal.append(d)
                require(minimal[0]<3 and minimal[1]<=minimal[2]<=minimal[3])
                records.append((i,j,(x,y),(z,w),tuple(minimal)))
            result[pairing]=records
        yield name,tuple(map(len,lines)),result


def score(rows,seal):
    totals=defaultdict(Counter)
    levels=defaultdict(Counter)
    coverage=defaultdict(Counter)
    for (name,lengths,groups),(src,miss,lines) in zip(rows,labelled(),strict=True):
        require((name,lengths)==(src,tuple(map(len,lines))))
        routine={p for _,_,p in lines[0]}
        matched={r[1] for r in groups['path']}
        require(len(matched)==len(groups['path'])==len({r[0] for r in groups['path']}))
        found=set()
        for j,(q,op,p) in enumerate(lines[1]):
            for tag,exists in [('eligible',True),('any_match',p in routine),('matched',j in matched)]:
                if exists:
                    coverage[str(q)][tag]+=1
                    found.add((q,tag))
        for q,tag in found:
            coverage[str(q)][tag+'_records']+=1
        for group,pairs in groups.items():
            present=set()
            for i,j,base,other,minimum in pairs:
                (x,u,p),(y,v,q)=lines[0][i],lines[1][j]
                tags=[group]
                if group=='path':
                    require(p==q)
                if u==v and x!=y:
                    tags.append(group+'_contrast')
                    if group=='order' and p==q:
                        tags.append('order_strict')
                switch=j>0 and y!=lines[1][j-1][0]
                if switch:
                    tags.append(group+'_transition')
                targets=(1<<x,1<<y)
                exact=base==targets
                for tag in tags:
                    present.add(tag)
                    row=totals[tag]
                    row.update(n=1,known=exact)
                    for arm,d in zip(ARMS,minimum,strict=True):
                        row[arm]+=int(d>=3 and exact)
                        row[arm+'_bound']+=int(d>=3)
                for side,target in enumerate(targets):
                    # With >=3 differences one substitution cannot make the
                    # opposite line compatible. Otherwise a worst response
                    # retains both. Base exclusions give a conservative bound.
                    phase=target.bit_length()-1
                    for tag in tags:
                        if tag.endswith('_transition') and not side:
                            continue
                        entry=levels[tag+'/q'+str(phase)]
                        entry.update(n=1,known=base[side]==target,
                                     excluded_bound=not (base[side]&target))
                        for arm,d in zip(ARMS,minimum,strict=True):
                            entry[arm]+=int(d>=3 and base[side]==target)
                            mask=base[side] if d>=3 else base[side]|other[side]
                            entry[arm+'_phase']+=int(mask==target)
            for tag in present:
                totals[tag]['records']+=1
    return dict(seal=seal['forecasts'],pairs=dict(totals),phase=dict(levels),
                paths=dict(coverage))


if __name__=='__main__':
    require(sys.argv[1:] in (['--seal'],['--score']))
    rows=list(forecasts(model()))
    seal=dict(forecasts=digest(rows),records=len(rows),
              inputs=json.loads((HERE/'seal382.json').read_bytes())['inputs'],
              files={p.name:sha256(p.read_bytes().replace(b'\r\n',b'\n')).hexdigest()
                     for p in (HERE/'PLAN382B.md',HERE/'spacing382.py',
                               a.LAB/'phase_request_spacing382.py')})
    if sys.argv[1:]==['--seal']:
        verify_or_write(SEAL.name,seal)
        print(seal['forecasts'])
    else:
        require(json.loads(SEAL.read_bytes())==seal)
        result=score(rows,seal)
        verify_or_write('results382b.json',result)
        print(result['pairs'])
        print(result['paths'])
