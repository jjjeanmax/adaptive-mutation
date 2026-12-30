"""Reconstruct the synthetic plans from the identified two files; independent replay."""
from collections import Counter,defaultdict
import hashlib
import json
from pathlib import Path
import sys
import types
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture334c as old
from capture334c import Call, Result, Seen, Note, check
from phase_request_ingress import Grant

HERE=Path(__file__).resolve().parent
K=Path("G:/dissertation/Lab02/series334")
BASE=K.parent/'series341'
SOURCE=Path("F:/claude-checks/review-20261230/m101/review_copy")
PINS={'plan96':'2083c3aed328fd88058a623b215025636832cf81da155992e0e0fd69dced203d',
      'script96':'8a6e98e2b619daafc0e5cf5f8d6672b5334113b158a4fb5a2c2ddb3dc6a88a16'}
OPS=dict(G=1,D=1,C=2,O=3,H=4,J=4,R=5,X=6)
LENGTH=dict(G=15,D=36,C=73,O=47,H=50,J=47,R=1212)
LENGTH.update({401:25,404:20,409:34})
H=lambda b:hashlib.sha256(b).hexdigest()


def modules():
    result=[]
    for name,pin in PINS.items():
        p=SOURCE/(name+'.py')
        src=p.read_bytes()
        check(H(src)==pin)
        mod=types.ModuleType(name)
        mod.__file__=str(p)
        sys.modules[name]=mod
        before=sys.path.copy()
        try:
            exec(compile(src,str(p),'exec'),mod.__dict__)
        finally:
            sys.path[:]=before
        result.append(mod)
    return result


def factory():
    binary,=[p for p in (K/'kernel').glob('duration334c.*.pyd')]
    check(H(binary.read_bytes())==json.loads((HERE/'seal334c.json').read_bytes())['code'][binary.name])
    check((K/'kernel'/'duration334c.pyx').read_text('utf8')==old.build.variant())
    return old.models(K)['physical/none']


def trials(seed):
    plan,script=modules()
    opened,sealed=plan.build(H(seed.encode()))
    for r,s in zip(opened['rows'],sealed['rows'],strict=True):
        if r['part']!=1 or r['reserve']:
            continue
        category=('reference/' if plan.reference(r) else 'nine/')+r['cell']['lookup']
        for runner in script.timeline(r,s)['executors']:
            yield category,runner['requests']


def events(rows):
    address={}
    alias='s0'
    seen=notes=()
    for i,r in enumerate(rows):
        symbol=r['op']
        token='op'+str(i)
        at=round(r['at_ms']*10**6)
        check(not notes or notes[0].received<at)
        q=Call(token,alias,r['method'],address.setdefault(r['service'],len(address)),OPS[symbol])
        yield (at,q,seen,None,None,notes),symbol if symbol in ('H','J') else None
        status=r['expect']
        new='s'+str(i+1) if symbol=='O' and status==200 else alias
        if symbol=='O':
            yield dict(authorizations=(Grant(token,alias,q.service,new,status==200),))
        else:
            width=LENGTH[symbol if status==200 else status]
            yield dict(ordinary=(Result(token,new,status,symbol in ('J','R') and status==200),None,width))
        seen=(Seen(token,new,at+4500000),)
        notes=(Note(token,alias,new,at+4000000,at+4500000,status==200),)
        alias=new


def audit():
    build=factory()
    stats=defaultdict(Counter)
    changes=defaultdict(Counter)
    phases=defaultdict(Counter)
    records=Counter()
    for section,rows in trials('collection96-sample'):
        model=build()
        counts=Counter()
        stream=events(rows)
        prev='begin'
        for r in rows:
            e,kind=next(stream)
            val=model.issue(e,subtype=kind)
            check(model.finish(e[1].token,**next(stream)) and not model.disabled)
            label=r['stage']
            bit=1<<label
            action=r['op']
            if section.startswith('nine'):
                phases[label].update(n=1,exact=int(val==bit),excluded=int(not val&bit))
            if label==0:
                counts.update(n=1,exact=int(val==1),excluded=int(not val&1))
                if not val&1 and section.startswith('nine'):
                    changes['now'][action]+=1
                    changes['prior'][prev]+=1
                    changes['prior_now'][prev+'/'+action]+=1
                    changes['mask'][val]+=1
            prev=action+'_'+str(r['expect'])
        if counts['n']:
            check(counts['n']==len(rows))
            counts.update(rows=1,passed=int(5*counts['exact']>=4*counts['n'] and 20*counts['excluded']<=counts['n']))
            stats[section].update(counts)
            if section.startswith('nine'):
                stats['combined'].update(counts)
        records[section]+=1
    binary,=(K.parent/'series337/kernel').glob('initial337.*.pyd')
    b=binary.read_bytes()
    check(H(b.replace(b'\r\n',b'\n'))==json.loads((HERE/'seal337.json').read_bytes())['code']['compiled'])
    return dict(planners=PINS,inventory=records,normal=stats,nine=phases,errors=changes,
                actual_binary337=H(b),lf_binary337=H(b.replace(b'\r\n',b'\n')))


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--write']))
    print(old.cap.t.verify_or_write(HERE/'checkdraft341.json',audit(),bool(sys.argv[1:])))
