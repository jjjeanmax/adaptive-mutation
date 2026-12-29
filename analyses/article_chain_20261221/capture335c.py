"""Post hoc mechanism check, one authenticated serial task per estimator."""
from hashlib import sha256
from pathlib import Path
import json
import os
import sys
import sysconfig
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture335b as b
import build335c as build
from capture335 import ARMS, cap, check, digest, p, predict, witness
import phase_request_next_read as predicate

KEYS = ARMS[1:4]


def pins(directory,old):
    prev = json.loads((HERE/'seal335b.json').read_bytes())
    check(prev['forecasts']==digest(directory/'forecasts335b.json')
          and prev['code']==b.pins(directory,old))
    main = Path(predicate.__file__)
    table = {f.name:digest(f) for f in (HERE/'seal335b.json',HERE/'PLAN335C.md',
        HERE/'build335c.py',Path(__file__),HERE/'score335c.py',main,
        main.parent/'tests'/('test_'+main.name))}
    k = directory/'kernel'
    check((k/(build.NAME+'.pyx')).read_text('utf8')==build.variant())
    binary = k/(build.NAME+sysconfig.get_config_var('EXT_SUFFIX'))
    table['compiled'] = sha256(binary.read_bytes()).hexdigest()
    return table


def models(directory):
    b.z.factories(directory)
    sys.path.insert(0,str(directory/'kernel'))
    import continued335c as ext
    import phase_request_intake_fused as fast
    check(Path(ext.__file__).parent==directory/'kernel')
    tree = json.loads(cap.p.f.MODEL.read_bytes())
    rules = cap.t.format262.table()
    table = json.loads(p.v.h.MODEL.read_bytes())['tables']['kind']
    def new(key):
        raw = ext.Incremental(tree,rules,False,False)
        model = fast.Fused(cap.ing.Ingress(raw),table)
        if key=='link':
            model = witness.Supported(model)
        if key=='bywork/none':
            model = b.z.c.ByWork(model)
        return model,raw
    return new


def capture(directory,old):
    base = json.loads((directory/'forecasts335.json').read_bytes())['grid']
    offset = json.loads((directory/'forecasts335b.json').read_bytes())
    new = models(directory)
    factory = b.z.factories(directory)
    rows = {}
    for key,pair,streams,rotation in b.cases(old):
        # A broken initial grant must never be treated as a valid key change.
        for k in KEYS:
            check_model,raw = new(k)
            for frame in streams[1][:rotation-1]:
                predict(check_model,frame)
            ev,sub,g,r = streams[1][rotation-1]
            check(g and r is None)
            check_model.issue(ev,subtype=sub)
            check(not check_model.finish(ev[1].token,authorizations=()) and check_model.disabled)
            check(raw.recovered==0)
        for mode in range(9):
            original = offset[f'{key}/{mode}'] if mode<6 else base[key+'/0/0']
            out = {}
            for k in KEYS:
                row = []
                for lane,stream in enumerate(streams):
                    m,raw = new(k)
                    control = factory[k]() if mode>=7 else None
                    ref = cap.unpack(original[k][lane])
                    before,after = bytearray(),bytearray()
                    recovered = []
                    for j,frame in enumerate(stream):
                        if mode<6:
                            erase = b.drop(mode,lane,j,rotation)
                        else:
                            erase = lane==1 and ((mode==7 and j>=rotation)
                                                 or (mode==8 and j>0 and j!=rotation))
                        before.append(predict(control,frame,erase) if control else ref[j])
                        prior = raw.recovered
                        after.append(predict(m,frame,erase))
                        if raw.recovered!=prior:
                            check(raw.recovered==prior+1 and not erase and j>0)
                            recovered.append(j)
                        if not recovered:
                            check(before[-1]==after[-1])
                    if mode>=6:
                        check(not recovered and before==after)
                    row.append([cap.pack(bytes(before)),cap.pack(bytes(after)),recovered])
                out[k] = row
            rows[f'{key}/{mode}'] = out
    check(len(rows)==486)
    return rows


if __name__=='__main__':
    old,directory = map(Path,sys.argv[1:])
    directory = directory.resolve(strict=True)
    check(directory.drive.upper()=='G:')
    out,seal = directory/'forecasts335c.json',directory/'seal335c.json'
    check(not out.exists() and not seal.exists())
    os.environ.update(TEMP=str(directory),TMP=str(directory),TMPDIR=str(directory))
    code = pins(directory,old)
    raw = capture(directory,old)
    check(code==pins(directory,old))
    with out.open('xb') as f:
        f.write(json.dumps(raw,sort_keys=True,separators=(',',':')).encode('ascii'))
    with seal.open('x',encoding='utf8',newline='\n') as f:
        json.dump(dict(code=code,forecasts=digest(out)),f,indent=2,sort_keys=True)
        f.write('\n')
    print(digest(out))
