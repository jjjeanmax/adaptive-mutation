"""Passive loss experiment. Keep main authorization, omit secondary messages only."""
from hashlib import sha256
from pathlib import Path
import json
import sys
import sysconfig
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336b as b
from capture336b import z,check,digest,cap,D,OLD,ROOT,BASE
import capture335c as old
import phase_request_granted_use as rule
import build336c

MODES = ('chain','catalog','service')
S = D.parent/'series335'
K = D/'kernel'
F = D/'forecasts336c.json'
SEAL = HERE/'seal336c.json'


def pins():
    prior = json.loads(b.SEAL.read_bytes())
    check(prior['code']==b.pins() and prior['forecasts']==digest(b.F))
    prev = json.loads((HERE/'seal335c.json').read_bytes())
    check(prev['code']==old.pins(S,OLD))
    check((K/(build336c.NAME+'.pyx')).read_text('utf8')==build336c.variant())
    binary = K/(build336c.NAME+sysconfig.get_config_var('EXT_SUFFIX'))
    main = Path(rule.__file__)
    table = {p.name:digest(p) for p in (main,main.parent/'tests'/('test_'+main.name),
          b.SEAL,HERE/'seal335c.json',HERE/'PLAN336C.md',HERE/'build336c.py',
          HERE/'score336c.py',Path(__file__))}
    table['compiled'] = sha256(binary.read_bytes()).hexdigest()
    return table


def factories():
    first = b.fac()['chain']
    catalog = old.models(S)
    sys.path.insert(0,str(K))
    import confirmed336c as ext
    import phase_request_intake_fused as fast
    check(Path(ext.__file__).parent==K)
    tree = json.loads(cap.p.f.MODEL.read_bytes())
    rules = cap.t.format262.table()
    table = json.loads(z.p.v.h.MODEL.read_bytes())['tables']['kind']
    def build():
        raw = ext.Incremental(tree,rules,False,False)
        model = fast.Fused(cap.ing.Ingress(raw),table)
        return b.chain.Chain(z.c.ByWork(model)),raw
    def legacy():
        model,raw = catalog(BASE)
        return b.chain.Chain(model),raw
    return {'chain':lambda:(first(),None),'catalog':legacy,'service':build}


def replays():
    for i,parts in z.sources(OLD):
        for d in (1000,2000,4000):
            for step in (50,125,300):
                yield f'grid/{i}/{d}/{step}',z.grid(i,parts,d,step),[d*k for k in range(5)]
    for name,parts in b.more():
        for d in range(3):
            yield f'varied/{name}/{d}',*b.varied(d,parts)


def test_primary(frames,models):
    j = next((i for i,f in enumerate(frames) if f[2] and f[2][0].granted),None)
    if j is None:
        return 0
    for factory in models.values():
        m,raw = factory()
        for f in frames[:j]:
            z.predict(m,f)
        ev,sub = frames[j][:2]
        m.issue(ev,subtype=sub)
        check(not m.finish(ev[1].token,authorizations=()) and m.disabled)
    return 1


def intact(frame,mode,cursor):
    ev,sub,g,r,site = frame
    at,q,seen,notice,change,batch = ev
    keep = []
    for s,n in zip(seen,batch,strict=True):
        cursor[0]+=1
        if mode=='full' or (mode!='none' and cursor[0]%4!=mode):
            keep.append((s,n))
    return ((at,q,tuple(p[0] for p in keep),notice,change,tuple(p[1] for p in keep)),sub,g,r,site)


def runs(frames,models,mode,multi):
    answers = {}
    cursor = [0]
    stream = [intact(f,mode,cursor) for f in frames]
    expected = []
    if multi:
        original = z.p.Split(lambda:models['chain']()[0])
        for j,(ev,sub,g,r,_) in enumerate(frames):
            original.issue(ev,subtype=sub)
            if not original.finish(ev[1].token,authorizations=g,ordinary=r):
                expected.append(j)
        if expected:
            check(frames[expected[0]][2]==() and (original.failed or original.stop_all))
    for k,factory in models.items():
        raw = []
        def lane():
            model,core = factory()
            if core is not None:
                raw.append(core)
            return model
        m = z.p.Split(lane) if multi else lane()
        out = bytearray()
        times = []
        failed = []
        for j,(ev,sub,g,r,_) in enumerate(stream):
            out.append(m.issue(ev,subtype=sub))
            if not m.finish(ev[1].token,authorizations=g,ordinary=r):
                check(multi and (m.failed or m.stop_all))
                failed.append(j)
            recovered = sum(x.recovered for x in raw)
            if recovered>len(times):
                check(recovered==len(times)+1 and ev[2] or (multi and recovered==len(times)+1))
                times.append(j)
        if multi:
            check(failed==expected and bool(expected)==bool(m.failed or m.stop_all))
        else:
            check(not m.disabled)
        if mode=='none':
            check(not times)
        if times:
            first = times[0]
            check(cap.unpack(answers['chain'][0])[:first]==out[:first])
        else:
            check(k=='chain' or cap.unpack(answers['chain'][0])==out)
        if mode=='full':
            check(k=='chain' or cap.unpack(answers['chain'][0])==out)
        answers[k] = [cap.pack(bytes(out)),times]
    return answers


def schedules(fact,ref):
    count=0
    out = {}
    for key,pair,_ in replays():
        lines = [[(*f,None) for f in z.c.old_events(z.inputs(line))] for line in pair]
        count+=test_primary([f[:4] for f in lines[1]],fact)
        for mode in ('full',0,1,2,3,'none'):
            result = [runs(line,fact,mode,False) for line in lines]
            if mode in ('full',0):
                drop = int(mode==0)
                data = key.split('/')
                before = (ref['grid']['/'.join(data[1:]+[str(drop),'0'])]
                          if data[0]=='grid' else ref['varied'][data[1]][data[2]+'/'+str(drop)])
                check(before['chain']==[r['chain'][0] for r in result])
            out[f'{key}/{mode}'] = result
    return out,count


if __name__=='__main__':
    check(not F.exists() and not (D/SEAL.name).exists())
    cap.audit.provenance(ROOT)
    before = pins()
    models = factories()
    ref = json.loads(b.F.read_bytes())
    sched,total = schedules(models,ref)
    print('schedules',len(sched),total,flush=True)
    records = {}
    for i,rec in enumerate(cap.a.ARCH.m.source(ROOT)):
        frames = list(z.p.streams(rec,i,'clean'))
        for mode in ('full',0,1,2,3,'none'):
            r = runs(frames,models,mode,True)
            if mode=='full':
                check(r['chain'][0]==ref['r08b'][str(i)]['chain'])
            records[f'{i}/{mode}'] = r
    check(pins()==before)
    with F.open('xb') as f:
        f.write(json.dumps(dict(schedules=sched,records=records,primary=total),
                           sort_keys=True,separators=(',',':')).encode())
    with (D/SEAL.name).open('x',encoding='utf8',newline='\n') as f:
        f.write(json.dumps(dict(code=before,forecasts=digest(F)),indent=2,sort_keys=True)+'\n')
    print(digest(F))
