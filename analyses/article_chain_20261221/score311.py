"""Report all eight fixed decisions. A positive interval alone is not timely delivery."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import capture311 as a
from capture311 import cap, check, new
from score299 import metadata

ARMS = new.ARMS
PIN = 'ff7f5e784be95a3ed2f23911e492d55e34dd3e30289079235bc44d9434b87451'
DEST = a.HERE/'scores311.json'


def count(cell, row, q, positive=None):
    bit = 1<<q
    for name,value in zip(ARMS,row,strict=True):
        t = cell.setdefault(name,Counter())
        if positive is not None:
            t.update(positive_correct=positive and value==bit,positive_window=positive)
        t.update(n=1,correct=value==bit,excluded=not value&bit,changed=value!=row[0],
                 gained=value==bit and row[0]!=bit,lost=value!=bit and row[0]==bit,
                 new_exclusions=not value&bit and bool(row[0]&bit),
                 wrong_singleton=value.bit_count()==1 and value!=bit)


def challenge(probes):
    out = defaultdict(dict)
    ref = {}
    seen = set()
    for prefix,delay,entry in probes:
        rows = a.unpack(entry)
        check(len(rows)==20 and (prefix,delay) not in seen)
        seen.add((prefix,delay))
        if prefix=='none':
            ref[delay]=rows
        for row,other in zip(rows,ref[delay],strict=True):
            for key in ('all',prefix):
                bucket = out[key]
                for name,x,y in zip(ARMS,row,other,strict=True):
                    bucket.setdefault(name,Counter()).update(n=1,q0=x==1,q3=x==8,
                        no0=not x&1,no3=not x&8,retain_both=x&9==9,
                        neither=x&9==0,changed_prefix=x!=y)
    check(len(seen)==40 and len(ref)==5 and len(out)==9)
    return out


def swap(rec,i,rows,edges):
    """Swap flags when possible, and separately exchange the whole snapshot including None."""
    sub = {e['request_id']:a.old.c.subtype(e['path']) for e in rec['events']
           if cap.base.f.t.p.direct(e)}
    stream = cap.remote(rec,i,'clean')
    engine = new.DenialClasses()
    changes = set()
    states = []
    for at,q,receipts,notice,change,batch in stream:
        reset = notice is not None
        if change is not None and change not in changes:
            changes.add(change)
            reset = True
        op = sub.get(q.token) if q.kind==4 else None
        row = rows[len(states)]
        check(row==engine.issue(row[0],at,q,receipts,changed=reset,subtype=op))
        _,symbol,_,snap,_ = engine.current
        states.append((symbol,snap))
        result,bit,size,source = next(stream)
        engine.close(result,bit,verified=source)
        check(not engine.stopped)
    check(len(states)==len(rows))
    results = defaultdict(dict)
    for phase,x,y,_ in edges:
        def flipped(j,k):
            op,s = states[j]
            _,other = states[k]
            if s is None or other is None:
                return rows[j]
            return new.compare(rows[j][0],s._replace(flags=other.flags),op)
        left,right = flipped(x,y),flipped(y,x)
        eligible = all(states[j][1] is not None for j in (x,y))
        # Diagnostic only. Do not treat a borrowed state as a verified binding.
        sx = new.compare(rows[x][0],states[y][1],states[x][0])
        sy = new.compare(rows[y][0],states[x][1],states[y][0])
        bit = 1<<phase
        for tag in ('all',str(phase)):
            for name,l,r,u,v,f,g in zip(ARMS,rows[x],rows[y],left,right,sx,sy,strict=True):
                results[tag].setdefault(name,Counter()).update(n=1,eligible=eligible,
                    actual=l==1 and r==bit,swapped=u==1 and v==bit,
                    changed=(l,r)!=(u,v),snapshot_swapped=f==1 and g==bit,
                    snapshot_changed=(l,r)!=(f,g),opposite_labels=r==1 and l==bit)
    return results


def validate(data,old):
    for key in ('n','correct','excluded'):
        check(data[key]==old[key])
    if 'positive_correct' in data:
        check(data['positive_correct']==old['positive_correct'])


def run(root):
    check(cap.a.c.digest(a.DEST)==PIN)
    doc = json.loads(a.DEST.read_bytes())
    check(doc['pins']==a.pins() and tuple(doc['arms'])==ARMS)
    previous = json.loads((a.HERE/'scores301c.json').read_bytes())
    controls = defaultdict(dict)
    for name,entry in doc['controls'].items():
        for row in a.unpack(entry):
            count(controls[name],row,0)
        validate(controls[name]['base'],previous['control'][name]['wide_second'])
    phases,totals,pairs = defaultdict(dict),defaultdict(dict),defaultdict(dict)
    passes,archive,flips = defaultdict(Counter),{},defaultdict(dict)
    it = zip(cap.a.ARCH.m.source(root),metadata(root),strict=True)
    for i,(rec,(refs,edges,first,truth)) in enumerate(it):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            rows = a.unpack(doc['archive'].pop(key))
            if mode=='clean':
                for tag,group in swap(rec,i,rows,edges).items():
                    for name,t in group.items():
                        flips[tag].setdefault(name,Counter()).update(t)
            for view,labels in truth.items():
                six = [{} for _ in range(6)]
                for r,y,ref in zip(rows,labels,refs,strict=True):
                    count(six[y],r,y,ref[0]<ref[1])
                for j,cell in enumerate(six):
                    for name,t in cell.items():
                        buckets = [totals[view],totals[view+'/'+mode],phases[view+'/'+str(j)]]
                        if mode=='clean':
                            buckets.append(phases[view+'/clean/'+str(j)])
                        for bucket in buckets:
                            bucket.setdefault(name,Counter()).update(t)
                if all(six):
                    archive[key+'/'+view] = [[(cell[name]['n'],cell[name]['correct'],
                        cell[name]['excluded'],cell[name]['positive_correct'],
                        cell[name]['new_exclusions']) for cell in six] for name in ARMS]
                    for name in ARMS:
                        passes[view+'/'+mode][name]+=cap.prior.passes([cell[name] for cell in six])
            for q,x,y,_ in edges:
                pos = all(refs[j][0]<refs[j][1] for j in (x,y))
                for k,name in enumerate(ARMS):
                    good = rows[x][k]==1 and rows[y][k]==(1<<q)
                    for tag in ('all',mode):
                        pairs[tag].setdefault(name,Counter()).update(n=1,both=good,
                            positive=good and pos,q3=q==3,both3=good and q==3,
                            positive3=good and pos and q==3,window3=pos and q==3)
    check(not doc['archive'] and len(archive)==392 and pairs['clean']['base']['n']==524)
    for k,t in totals.items():
        validate(t['base'],previous['total'][k]['wide_second'])
    for mode in cap.MODES:
        for k,value in previous['pairs'][mode]['wide_second'].items():
            check(pairs[mode]['base'][k]==value)
    successes = {view:{name:sum(passes[view+'/'+mode][name]==4 for mode in cap.MODES)
                       for name in ARMS} for view in truth}
    return dict(control=controls,archive=archive,successes=successes,swaps=flips,
                challenge=challenge(doc['challenge']),pairs=pairs,total=totals,phase=phases,
                passes=passes,capture=PIN,program=cap.a.c.digest(Path(__file__)),arms=ARMS)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    doc = run(Path(sys.argv[1]))
    print(cap.verify_or_write(DEST,doc,len(sys.argv)==3))
    print(doc['successes'])
