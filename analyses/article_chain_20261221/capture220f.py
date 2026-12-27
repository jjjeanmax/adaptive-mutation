"""Exploratory q1-only refinement. The phase was chosen after 220D/E."""
from base64 import b64decode
import json
from pathlib import Path
import sys
import zlib
import capture220e as e
from capture220e import d, c, check, HERE, verify_or_write, pin, pack
from phase_request_adjacent import reconcile

LOCK = '2d0bd19f6f280ec34f2378da4334516bf3accad998519dc42d66205f9fe8d6e9'
SEAL = HERE/'sealed220f.json'


def adjust(model,key,b,candidate):
    _,t = model.choose(key,b,reconcile(b,candidate))
    return t if t==2 else b


def freeze(folder,root):
    expected = json.loads(e.SEAL.read_bytes())
    check(verify_or_write(e.SEAL,expected,False)==LOCK and c.digest(d.SEAL)==e.LOCK)
    for name,value in expected['pins'].items():
        check(c.digest((e.LAB if name.startswith('phase_') else HERE)/name)==value)
    old = d.archive()
    primary = json.loads(d.SEAL.read_bytes())
    models = e.develop(folder,root)
    jobs = {}
    for part in d.PARTS:
        for i,rec in enumerate(d.cases(folder,root,part)):
            raw,cuts = d.data(rec,part)
            for mode,it in e.patterns(raw,cuts,i):
                keys = tuple(it)
                head = f'{part}/{mode}/{i}/'
                pair = primary['jobs'].pop(head+'pair')
                masks = b64decode(pair[d.COLUMNS.index('families')],validate=True)
                model = models[mode]
                check(pin(pack(sorted(model.counts.items(),key=pack)).encode())==expected['support'][mode])
                for case in (c.prior.CASES if part=='r08b' else ('pair',)):
                    tag = head+case
                    baseline = zlib.decompress(b64decode(old.pop(tag)[0],validate=True))
                    triples = tuple(zip(keys,baseline,masks,strict=True))
                    if case=='pair':
                        check(baseline==b64decode(pair[0],validate=True))
                        prev = [(k,b,*model.choose(k,b,reconcile(b,m))) for k,b,m in triples]
                        check(pin(pack(prev).encode())==expected['records'].pop(tag))
                    jobs[tag] = [(b,adjust(model,k,b,m)) for k,b,m in triples]
    check(not expected['records'] and not primary['jobs'] and len(jobs)==216)
    paths = (Path(__file__),HERE/'PLAN220F.md')
    return dict(pins={x.name:c.digest(x) for x in paths},base=LOCK,
                records={k:pin(pack(v).encode()) for k,v in jobs.items()}),jobs


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    seal,_ = freeze(*map(Path,sys.argv[1:3]))
    print(verify_or_write(SEAL,seal,len(sys.argv)==4))
