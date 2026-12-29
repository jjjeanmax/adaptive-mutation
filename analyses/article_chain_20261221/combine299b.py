"""Post hoc: can adding only alternatives preserve previous correct answers?"""
from collections import Counter, defaultdict
from itertools import product
import json
from pathlib import Path
import sys
import controls299 as ctrl
import capture298c as prev
import capture299 as c
from score299 import PIN, metadata
from capture299 import check, cap, HERE, b, d, s

OUT = HERE/'checks299b.json'
ARMS = ('base','previous','kind','previous_kind','combined','always','refined')
OLD = 'd529c73824b6a56a9469e5c693bb2ef3e58b13c7833abbef08fbcb6f8986f78f'


def options(row, older, pat, table):
    base = row[0]
    check(older[0]==base and older[1] | base == older[1])
    stage = older[1] | row[2]
    combined = stage
    if not base & 1 and len(pat)>1 and pat[-1]!='?' and pat[-3:] not in table:
        combined |= 1
    check(combined & base == base)
    return (base, older[1], row[2], stage, combined, base | 1, row[11])


def logical():
    for extra,step,pause in product(('', 'D','X','HJ'),(*d.STEPS,250000000,251000000),(0,500000000)):
        seq = 'O'+extra+'CCCCC'
        sub = {str(i):op for i,op in enumerate(seq) if op in 'HJ'}
        stream = []
        for i,row in enumerate(ctrl.single(seq,step)):
            if i%2==0 and i>=2:
                at,q,acks,notice,change,batch = row
                if i>2:
                    acks = tuple(r._replace(stamp=r.stamp+pause) for r in acks)
                    batch = tuple(r._replace(returned=r.returned+pause,received=r.received+pause)
                                  for r in batch)
                row = at+pause,q,acks,notice,change,batch
            stream.append(row)
        yield 'five',(extra,step,pause),stream,sub,()


def summarize(model):
    setup = cap.base.f.model()
    groups = defaultdict(lambda: {name:Counter() for name in ARMS})
    def add(tags,row):
        for tag in tags:
            for name,m in zip(ARMS,row,strict=True):
                cap.prior.record(groups[tag][name],0,row[0],m)
    traces = []
    for source in (ctrl.scenarios(),logical()):
        for mode,meta,stream,sub,expected in source:
            baseline = list(b.issued(iter(stream),setup))
            check(not expected or tuple(baseline[-5:])==expected)
            new = c.predict(iter(stream),iter(baseline),sub,model)
            earlier,stopped = prev.project(iter(stream),iter(baseline))
            check(not stopped)
            values,keys = [],[]
            for (row,lengths,signatures),old in zip(new,earlier,strict=True):
                keys.append(signatures[-1])
                values.append(options(row,old,keys[-1],model['split']))
            if mode=='five':
                extra,step,pause = meta
                traces.append([extra,step,pause,keys[-5:],values[-5:]])
                for i,row in enumerate(values[-5:],1):
                    tags = ['five',f'five/{i}']
                    if i==5:
                        tags.append('last/'+keys[-1])
                    add(tags,row)
            elif mode=='extended':
                for i,row in enumerate(values[-2:],1):
                    add([mode,f'{mode}/{i}'],row)
            else:
                ids = Counter()
                for who,row in zip(meta,values[-5:],strict=True):
                    ids[who]+=1
                    add([mode,f'{mode}/{who}',f'{mode}/{who}{ids[who]}'],row)
    check(len(traces)==56)
    return dict(traces=traces,controls=groups)


def archive(root,model):
    check(cap.a.c.digest(c.DEST)==PIN and cap.a.c.digest(prev.DEST)==OLD)
    new = json.loads(c.DEST.read_bytes())
    old = json.loads(prev.DEST.read_bytes())
    check(not old['stopped'])
    stats = defaultdict(Counter)
    changes = defaultdict(set)
    different = Counter()
    pairs = []
    for i,(refs,matched,first,labels) in enumerate(metadata(root)):
        for mode in cap.MODES:
            key = f'{i}/{mode}'
            earlier = prev.unpack(old['archive'].pop(key))
            seq = list(c.unpack(new['archive'].pop(key),new['book']))
            if mode=='clean':
                for q,x,y,_ in matched:
                    if q==3:
                        pairs.append([[seq[j][2][2],refs[j][1]-refs[j][0],
                                      seq[j][0][0],seq[j][0][11]] for j in (x,y)])
            for j,((row,lengths,signatures),before) in enumerate(zip(seq,earlier,strict=True)):
                choices = options(row,before,signatures[-1],model['split'])
                if choices[4]!=row[0]:
                    changes['combined'].add((i,j))
                if row[2]!=row[0]:
                    changes['kind'].add((i,j))
                if row[11]!=row[0]:
                    changes['refined'].add((i,j))
                for view in d.PROTOCOL.VIEWS:
                    q = labels[view][j]
                    b0 = row[0]
                    if view=='primary' and row[11]!=b0 and b0 & (1<<q) and not row[11] & (1<<q):
                        different['new_exclusions'] += 1
                        different['on_changed_label'] += q!=labels['ordered'][j]
                        different['positive_interval'] += refs[j][1]>refs[j][0]
                    for name,m in zip(ARMS,choices,strict=True):
                        if m!=b0:
                            cap.prior.record(stats[view+'/'+name],q,b0,m)
    check(not old['archive'] and not new['archive'])
    return dict(changed=stats,unique={k:len(v) for k,v in changes.items()},pairs=pairs,
                exclusions=different)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    c.pins()
    model = json.loads(c.MODEL.read_bytes())['tables']
    doc = dict(arms=ARMS,**summarize(model),archive=archive(Path(sys.argv[1]),model),
               pins={p.name:cap.a.c.digest(p) for p in (Path(__file__),Path(ctrl.__file__),
                     HERE/'PLAN299B.md',c.DEST,prev.DEST,c.MODEL)})
    print(cap.verify_or_write(OUT,doc,len(sys.argv)==3))
