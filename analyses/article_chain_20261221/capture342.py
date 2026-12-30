"""One-way passive replay. No phase labels are passed to issue or finish."""
from pathlib import Path
import json
import sys
import zlib

sys.path.insert(0,str(Path(__file__).resolve().parent))
import trial341m as m
from trial341m import HERE,check,H,d
import phase_request_pooled as p

DEST=m.BASE.parent/'series342'/'forecast342.z'
ARMS=('sticky','pool','no_start','loss4','loss_all')
SEEDS=('lab02-342-cold-0','lab02-342-cold-1')


def pins():
    return m.pins() | {k:H((HERE/k).read_bytes()) for k in (
        'PLAN342.md','capture342.py','score342.py','seal341m.json')} | {
        'pooled':H(Path(p.__file__).read_bytes())}


def training():
    for split,_,group in m.history():
        if split=='train':
            for case,_ in group:
                yield case
    for _,group in m.scenario('lab02-341-fit','plan'):
        for case,_ in group:
            yield case


def batches():
    yield from m.batches()
    for family in ('plan','long'):
        for seed in SEEDS:
            for name,group in m.scenario(seed,family):
                yield 'cold_'+family,name,group


def forecast(inputs,models,only_last):
    streams=[model.stream() for model in models]
    answers=bytearray()
    for j,(op,status) in enumerate(inputs):
        masks=[s.issue(op) for s in streams]
        # Removing outcomes must not exclude any compatible unmasked phase.
        check(all((masks[1] & x)==masks[1] for x in masks[3:]))
        answers.extend(masks)
        for k,s in enumerate(streams):
            s.finish(None if k==4 or (k==3 and j%16<4) else status)
    return (answers[-len(ARMS):] if only_last else answers).hex()


def capture():
    check(DEST.resolve().drive.upper()=='G:' and not DEST.exists())
    frozen=pins()
    train=list(training())
    check(len(train)==672)
    shared=p.fit(train)
    models=(p.fit(train,sticky=True),shared,p.fit(train,start=False),shared,shared)
    rows=[]
    for family,name,group in batches():
        obs=[forecast(((u,c) for u,c,_ in case),models,family=='pair') for case,_ in group]
        rows.append((family,name,obs))
    check(frozen==pins())
    payload=dict(pins=frozen,keys=[len(a.table) for a in models],rows=rows)
    with DEST.open('xb') as f:
        f.write(zlib.compress(json.dumps(payload,separators=(',',':'),sort_keys=True).encode(),9))
    print(H(DEST.read_bytes()),len(rows),payload['keys'])


if __name__=='__main__':
    check(sys.argv[1:]==['--collect-once'])
    capture()
