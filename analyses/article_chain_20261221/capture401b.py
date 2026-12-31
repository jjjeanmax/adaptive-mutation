"""Evaluate q0-q5 responses before any data from the next response."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import zlib

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from calibration369 import fit, digest, require, a, cases, safe, Stream, verify_or_write
from phase_response_witness import Completion, Binding
from phase_request_channel import m
from channel368 import commit


ARMS=('full','loss','union','bit','packed','partial','flipped')


def inputs(labels):
    yield from cases(labels)
    blob=safe(a.BASE/'r06.z').read_bytes()
    require(sha256(blob).hexdigest()==a.PINS['r06.z'])
    records=json.loads(zlib.decompress(blob))
    require(len(records)==216)
    for i,rec in enumerate(records):
        require(rec['split']=='held_out_test')
        lines=[[],[]]
        for row in rec['rows']:
            side=('legit','agent').index(row[5])
            if labels:
                require(type(row[6]) is int and 0<=row[6]<6 and (side or row[6]==0))
                x=row[6]
            else:
                x=(a.operation(row),row[4])
                require(a.request(x[0])[0]==row[1])
            lines[side].append(x)
        shift=sha256(f'401b/{i}'.encode()).digest()[0]%32
        yield 'r06','paired' if lines[1] else 'single',rec['miss'],shift,lines


def produce(source, table, model, line, offset, key):
    old=Stream(source,table)
    union=model.model.stream()
    bit,packed,partial,flipped=(model.stream(key) for _ in range(4))
    result=bytearray()
    for i,(op,code) in enumerate(line):
        method= a.request(op)[0]
        args=i,method,op
        u=union.issue(*args)
        b=bit.issue(*args)
        p=packed.issue(*args)
        h=partial.issue(*args)
        f=flipped.issue(*args)
        result.extend((old.issue(*args),u,b,p,h,f))
        require((p&b)==p and (b&u)==b and (p&h)==p and (h&u)==h)
        j=(i+offset)%32
        visible=code if j>=4 else None
        old.finish(visible)
        union.finish(visible)
        if visible is not None:
            for stream in (bit,packed,partial,flipped):
                stream.finish(visible)
        else:
            regular=model.pack(key,*args,code)
            binary=model.pack(key,*args,code,binary=True)
            bit.finish(witness=binary)
            packed.finish(witness=regular)
            partial.finish(witness=regular if j else None)
            n=len(model.model.options[m.OPS.index(op)])
            flipped.finish(witness=regular if j else regular._replace(symbol=(regular.symbol+1)%n))
    return bytes(result)


def forecasts():
    source,table=fit()
    require(digest([sorted((repr(k),v) for k,v in t.items()) for t in table])==
            json.loads((HERE/'seal369.json').read_bytes())['tables'])
    model=Completion(source,table)
    sizes=dict(zip(m.OPS,map(len,model.model.options),strict=True))
    require(sizes==json.loads((HERE/'seal394d.json').read_bytes())['summary']['options'])
    widths={op:(n-1).bit_length() for op,n in sizes.items()}
    for op in m.OPS:
        col=m.OPS.index(op)
        for status in range(100,600):
            label=model.pack(Binding(369,1,1),0,*a.request(op),status)
            require(model.model.options[col][label.symbol]==model.model.normalize(col,status))
    rows=[]
    manifest=[]
    cost=defaultdict(Counter)
    cache={}
    for j,(name,group,miss,shift,lines) in enumerate(inputs(False)):
        pair=[]
        for side,line in enumerate(lines):
            key=Binding(369,side+1,j+1)
            base=Stream(source,table)
            complete=bytearray()
            for i,(op,code) in enumerate(line):
                complete.append(base.issue(i,*a.request(op)))
                base.finish(code)
            shifts=[]
            for delta in range(1 if name=='r06' else 32):
                offset=(shift+delta)%32
                ckey=(tuple(line),offset)
                if ckey not in cache:
                    cache[ckey]=produce(source,table,model,line,offset,key)
                result=cache[ckey]
                require(result[3::6]==complete and len(result)==len(complete)*6)
                shifts.append(result)
            pair.append((bytes(complete),shifts))
            lost=[widths[op] for i,(op,code) in enumerate(line) if (shift+i)%32<4]
            cost[name].update(bits=sum(lost),hidden=len(lost),one=lost.count(1),
                              all_bits=sum(widths[x] for x,y in line),n=len(line))
        rows.append((name,group,miss,shift,pair))
        manifest.append(digest([name,group,miss,shift,lines,
            [(full.hex(),[o.hex() for o in shifts]) for full,shifts in pair]]))
        if (j+1)%40==0:
            print('Processed',j+1,flush=True)
    require(len(rows)==276)
    return rows,dict(records=len(rows),observations=digest(manifest),classes=sizes,cost=dict(cost))


def cell(hist,detail):
    stats=defaultdict(Counter)
    for (q,side,change,answers),n in hist.items():
        old=answers[1]
        truth=1<<q
        tags=['all']
        if not side: tags.append('routine')
        elif not q: tags.append('preparation')
        if detail: tags.append('q'+str(q))
        if change:
            tags.append('transition')
            if detail or q==2:tags.append('transition_q'+str(q))
        for arm,p in zip(ARMS,answers,strict=True):
            c=dict(n=n,correct=n*int(p==truth),excluded=n*int(not (p&truth)),
                   rescued=n*int(not old&truth and bool(p&truth)),
                   new_exclusions=n*int(bool(old&truth) and not p&truth),
                   lost=n*int(old==truth and p!=truth),gained=n*int(p==truth and old!=truth),
                   differs_full=n*int(p!=answers[0]),
                   missed_full=n*int(answers[0]==truth and not p&truth))
            for tag in tags:
                stats[tag+'/'+arm].update(c)
    return dict(stats)


def score(rows,seal):
    hist=defaultdict(Counter)
    passes=defaultdict(Counter)
    record_counts=defaultdict(Counter)
    for (n,g,k,shift,pair),lab in zip(rows,inputs(True),strict=True):
        require((n,g,k,shift)==lab[:4])
        local=Counter()
        for side,((full,shifts),labels) in enumerate(zip(pair,lab[4],strict=True)):
            for d,data in enumerate(shifts):
                h=hist[n,d]
                require(len(full)==len(labels) and len(data)==6*len(labels))
                for i,q in enumerate(labels):
                    answers=bytes([full[i]])+data[i*6:i*6+6]
                    entry=q,side,i>0 and labels[i-1]!=q,answers
                    h[entry]+=1
                    if not d:local[entry]+=1
        stats=cell(local,True)
        qs={q for q,_,_,_ in local}
        require(qs)
        record_counts[n].update(blocks=1,missing=k,six=int(len(qs)==6))
        for arm in ARMS:
            samples=[stats['q'+str(q)+'/'+arm] for q in qs]
            ok=all(5*x['correct']>=4*x['n'] and 20*x['excluded']<=x['n'] for x in samples)
            passes[n].update({arm:int(ok),arm+'_six':int(ok and len(qs)==6)})
    main={n:cell(hist[n,0],True) for n in ('r04','r05','r06')}
    prior=json.loads((HERE/'results394d.json').read_bytes())['primary']
    for n in ('r04','r05'):
        for method,prev in [('loss','old'),('union','union'),('full','full')]:
            for tag in ('all','routine','transition','transition_q2'):
                for metric in ('correct','excluded','n'):
                    require(main[n][tag+'/'+method][metric]==prior[n][tag+'/'+prev][metric])
    offsets=[]
    for i in range(32):
        stats=cell(hist['r04',i]+hist['r05',i],False)
        offsets.append({a:[stats['all/'+a][f] for f in ('correct','excluded','lost','gained',
            'rescued','new_exclusions','missed_full','differs_full')] for a in ARMS})
    return dict(seal=seal,main=main,counts=dict(record_counts),passes=dict(passes),offsets=offsets,
                fields='correct excluded lost gained rescued new_exclusions missed_full differs_full')


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--score']))
    rows,summary=forecasts()
    if sys.argv[1:]:
        require(json.loads(subprocess.check_output(
            ['git','show','HEAD:./seal401b.json'],cwd=HERE))['summary']==summary)
    else:
        commit([summary],dict(summary=summary),'seal401b.json')
    result=score(rows,summary)
    verify_or_write('results401b.json',result)
    print(result['main']['r06']['all/packed'])
