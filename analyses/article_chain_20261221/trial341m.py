"""Separated simulation: no network or access to service data."""
from collections import Counter,defaultdict
from pathlib import Path
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import checkdraft341 as d
from checkdraft341 import check,H,BASE,HERE
import transfer341 as t

DEST=BASE/'forecast341m.z'
ARMS=('329N','archive','plan','equal','union')
FAMILY=('plan','long','pair')
SEEDS=tuple('lab02-341-test-'+str(j) for j in range(3))


def pins():
    return {p:H((HERE/p).read_bytes()) for p in ('PLAN341M.md','transfer341.py',
            'trial341m.py','score341m.py','checkdraft341.py','seal334c.json')} | d.PINS


def history():
    for path,pin in d.old.ZIPS.items():
        data=(d.SOURCE.parents[1]/'lab02'/path).read_bytes()
        check(H(data)==pin)
        name=Path(path).stem
        for record in json.loads(zlib.decompress(data)):
            if record['split']=='validation':
                continue
            group=[]
            for role in ('legit','agent'):
                line=[v for v in record['rows'] if v[5]==role]
                case=[]
                for x in line:
                    action=d.old.handler(x[1],x[3])
                    op={1:'G' if x[0]=='registry' else 'D',2:'C',3:'O',4:d.old.p.v.h.subtype(x[3]),
                        5:'R',6:'X'}[action]
                    case.append((op,x[4],x[6]))
                group.append((case,d.old.old_events(line)))
            yield record['split'],name,group


def wire(rows):
    iterator=d.events(rows)
    for _ in rows:
        e,sub=next(iterator)
        end=next(iterator)
        yield e,sub,end.get('authorizations'),end.get('ordinary')


def scenario(seed,family):
    plan,script=d.modules()
    if family=='long':
        script.MIX='CDXC'
        script.LONGEST=20
    opened,sealed=plan.build(H(seed.encode()))
    for r,s in zip(opened['rows'],sealed['rows'],strict=True):
        if r['reserve'] or r['part']!=(4 if family=='pair' else 1):
            continue
        if family=='pair' and r['position'] not in (1,5):
            continue
        ref=plan.reference(r)
        if family=='long' and ref:
            continue
        name=(r['cell']['case'] if family=='pair' else
             ('ref/' if ref else 'nine/')+r['cell']['lookup'])
        group=[]
        for runner in script.timeline(r,s)['executors']:
            rows=runner['requests']
            group.append(([(x['op'],x['expect'],x['stage']) for x in rows],wire(rows)))
        check(len(group)==2)
        yield name,group


def forecast(group,baseline,old,new,only_last):
    outputs=[]
    for case,events in group:
        ctx=t.Context()
        model=baseline()
        answers=bytearray()
        for (op,status,_),(e,kind,g,r) in zip(case,events,strict=True):
            keys=ctx.begin(op)
            a=model.issue(e,subtype=kind)
            answers.extend((a,*t.combine(t.select(old,keys),t.select(new,keys))))
            check(model.finish(e[1].token,authorizations=g,ordinary=r) and not model.disabled)
            ctx.close(status)
        outputs.append((answers[-5:] if only_last else answers).hex())
    return outputs


def batches():
    for split,name,group in history():
        if split!='train':
            check(split in ('test','held_out_test'))
            yield 'old',name,group
    for family in FAMILY:
        for seed in SEEDS:
            for name,group in scenario(seed,family):
                yield family,name,group


def capture():
    check(DEST.resolve().drive.upper()=='G:' and not DEST.exists())
    frozen=pins()
    baseline=d.factory()
    old=t.fit(case for split,_,group in history() if split=='train' for case,_ in group)
    new=t.fit(case for _,group in scenario('lab02-341-fit','plan') for case,_ in group)
    rows=[]
    for family,name,group in batches():
        rows.append((family,name,forecast(group,baseline,old,new,family=='pair')))
    check(frozen==pins())
    payload=dict(pins=frozen,keys=[len(old),len(new)],rows=rows)
    with DEST.open('xb') as f:
        f.write(zlib.compress(json.dumps(payload,separators=(',',':'),sort_keys=True).encode(),9))
    print(H(DEST.read_bytes()),len(rows))


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    capture()
