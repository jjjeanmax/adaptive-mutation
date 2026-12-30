"""Passive experiment with missing secondary messages. No current response at issue."""
from pathlib import Path
import json
import sys
import sysconfig

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture336c as c
from capture336c import cap, check, digest, z, b, ROOT
import build337
import phase_request_initial_use as rule

D = (c.D.parent/'series337').resolve(strict=True)
check(D.drive.upper()=='G:' and ROOT.resolve(strict=True).drive.upper()=='G:')
K = D/'kernel'
F = D/'forecasts337.json'
SEAL = HERE/'seal337.json'
MODES = ('service','positive','matched')
ARCH = (*MODES,'returned','both')
LOSS = ('full','first','two','three','four','second','periodic','none')
MULTI = (*LOSS,'global')


def pins():
    seal = json.loads(c.SEAL.read_bytes())
    check(seal['code']==c.pins() and seal['forecasts']==digest(c.F))
    check((K/(build337.NAME+'.pyx')).read_text('utf8')==build337.variant())
    binary = K/(build337.NAME+sysconfig.get_config_var('EXT_SUFFIX'))
    main = Path(rule.__file__)
    table = {p.name:digest(p) for p in (main,main.parent/'tests'/('test_'+main.name),
          main.parent/'loopback_entity_testbed_r08b.py',c.SEAL,HERE/'PLAN337.md',
          HERE/'build337.py',HERE/'score337.py',Path(__file__))}
    table['compiled'] = digest(binary)
    return table


def factories():
    old = c.factories()['service']
    sys.path.insert(0,str(K))
    import initial337 as ext
    import phase_request_intake_fused as fast
    check(Path(ext.__file__).parent==K)
    tree = json.loads(cap.p.f.MODEL.read_bytes())
    rules = cap.t.format262.table()
    table = json.loads(z.p.v.h.MODEL.read_bytes())['tables']['kind']
    def build(mode):
        raw = ext.Incremental(tree,rules,False,False,mode)
        model = fast.Fused(cap.ing.Ingress(raw),table)
        return b.chain.Chain(z.c.ByWork(model)),raw
    return {'service':old,**{mode:lambda m=mode:build(m) for mode in ARCH[1:]}}


def profile(frames,mode):
    """Omit receipts by originating request within each lane, including rotations.

    Track a lane using only the initial key and past primary grants.
    The periodic and global controls follow the original delivery order.
    """
    positions = {}
    tasks = {}
    offset = dropped = 0
    prefix = {'first':1,'two':2,'three':3,'four':4}.get(mode,0)
    out = []
    for ev,sub,g,r,site in frames:
        at,q,seen,notice,change,batch = ev
        n = tasks.get(q.before,0)+1
        check(q.token not in positions)
        positions[q.token] = n
        keep = []
        for s,note in zip(seen,batch,strict=True):
            offset+=1
            j = positions[s.token]
            if (j<=prefix or mode=='none' or (mode=='second' and j==2)
                    or (mode=='periodic' and offset%4==1)
                    or (mode=='global' and offset==1)):
                dropped+=1
            else:
                keep.append((s,note))
        out.append(((at,q,tuple(p[0] for p in keep),notice,change,
                     tuple(p[1] for p in keep)),sub,g,r,site))
        tasks[q.before] = n
        if g:
            after = g[0].after
            if after!=q.before:
                check(after not in tasks)
                tasks[after] = n
    return out,dropped


def predict(frames,model,method,multi):
    cores = []
    def lane():
        m,raw = model()
        cores.append(raw)
        return m
    m = z.p.Split(lane) if multi else lane()
    out = bytearray()
    joined,failed = {},[]
    for j,(ev,sub,g,r,_) in enumerate(frames):
        out.append(m.issue(ev,subtype=sub))
        if method!='service':
            for index,core in enumerate(cores):
                reason = core.initial.reason
                if reason is not None and index not in joined:
                    check(reason!='returned' or (multi and method in ('returned','both')))
                    joined[index] = (j,reason)
        if not m.finish(ev[1].token,authorizations=g,ordinary=r):
            check(multi and (m.failed or m.stop_all))
            failed.append(j)
    if multi:
        check(bool(failed)==bool(m.failed or m.stop_all))
    else:
        check(not m.disabled)
    return bytes(out),list(joined.values()),failed


def runs(frames,models,loss,multi,prior,expected):
    stream,dropped = profile(frames,loss)
    answers = {'dropped':dropped}
    for method in (ARCH if multi else MODES):
        a,joins,fail = predict(stream,models[method],method,multi)
        check(fail==expected)
        if method=='service':
            base = a
            if prior is not None:
                check(cap.unpack(prior)==a)
        if loss in ('full','second') and (not multi or method in MODES):
            check(not joins)
        if joins:
            pos = min(j for j,_ in joins)
            check(base[:pos]==a[:pos])
        else:
            check(base==a)
        answers[method] = [cap.pack(a),joins]
    return answers


def schedules(fact,ref):
    count=0
    out = {}
    for key,pair,_ in c.replays():
        lines = [[(*f,None) for f in z.c.old_events(z.inputs(line))] for line in pair]
        count+=c.test_primary([f[:4] for f in lines[1]],{k:fact[k] for k in MODES})
        for loss in LOSS:
            prior = ref['schedules'].get(key+'/'+('1' if loss=='periodic' else loss))
            out[key+'/'+loss] = [runs(line,fact,loss,False,
                prior[j]['service'][0] if prior else None,[]) for j,line in enumerate(lines)]
    return out,count


def archives(fact,ref):
    records = {}
    failures = {}
    for i,rec in enumerate(cap.a.ARCH.m.source(ROOT)):
        frames = list(z.p.streams(rec,i,'clean'))
        _,_,expected = predict(frames,fact['service'],'service',True)
        if expected:
            check(i==2 and frames[expected[0]][2]==() and len(expected)==92)
            failures[str(i)] = [expected[0],len(expected)]
        for loss in MULTI:
            prior = ref['records'].get(f'{i}/'+('1' if loss=='periodic' else loss))
            records[f'{i}/{loss}'] = runs(frames,fact,loss,True,
                prior['service'][0] if prior else None,expected)
    return records,failures


if __name__=='__main__':
    check(not F.exists() and not (D/SEAL.name).exists())
    cap.audit.provenance(ROOT)
    before = pins()
    models = factories()
    ref = json.loads(c.F.read_bytes())
    sched,total = schedules(models,ref)
    print('schedules',len(sched),total,flush=True)
    records,failures = archives(models,ref)
    check(pins()==before)
    with F.open('xb') as f:
        f.write(json.dumps(dict(schedules=sched,records=records,primary=total,failures=failures),
                           sort_keys=True,separators=(',',':')).encode())
    with (D/SEAL.name).open('x',encoding='utf8',newline='\n') as f:
        f.write(json.dumps(dict(code=before,forecasts=digest(F)),indent=2,sort_keys=True)+'\n')
    print(digest(F))
