"""Additional controls and omission analysis. No timers. Uses PLAN385C."""
import sys
import json
from pathlib import Path
from hashlib import sha256
from functools import lru_cache

sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385b import (check, HERE, train, train_seal, series, digest, store, ALL,
                         controls, LANES, LOSSES, masked)
from phase_dispatch_completions import alternatives
from phase_response_context import ResponseModel
from calibrate364 import a, read_set

PINS = {
 'routine313':'d8238c9ff648fedfe749033736f025656b64e29d100a60ba48a8415429727f31',
 'routine313b':'8c274e2784847e6800272e969a962de68d7163e58041755a06aef738e7e42808',
 'routine313c':'2561169bad5b77d324f43160c2ca8de5c3062e64f539315d2a556cf92cada0c7',
 'routine314':'8edf2ab754ca2a53bcc4e6348d793b26852068c65f39e19a0c219f50095cd8af',
 'response316':'57f37583510db91da8598cfc40490967994bf862504d6e5051a9639748f077a4'}
ARMS = ('refuse','finite','open','old','mixed','guard','open_mixed','open_guard')


def read(name):
    raw = (HERE/(name+'.json')).read_bytes().replace(b'\r\n',b'\n')
    check(sha256(raw).hexdigest()==PINS[name])
    return json.loads(raw)['rows']


def replay():
    models = train()
    check(train_seal(models)==json.loads((HERE/'seal385b.json').read_bytes())['tables'])
    table=models[-1]
    old=ResponseModel(read('response316'))
    codes=tuple(tuple(sorted({s for prefix,v in table.rows for g,s in prefix if g==m}))
                for m in (0,1))
    check(codes==((200,401,404),(200,401,409)))
    finite=alternatives(table,old,codes)
    wide=alternatives(table,old,codes,unrestricted=True)

    @lru_cache(maxsize=1024)
    def run(sequence):
        modes = finite(),wide()
        out=[]
        for i,(m,status) in enumerate(sequence):
            f,w = (mode.take(i,m) for mode in modes)
            refuse = ALL if any(v is None for _,v in modes[0].suffix) else f.raw
            check(w.raw | f.raw == w.raw and f.fallback==w.fallback)
            out.append((refuse,f.raw,w.raw,f.fallback,f.combined,f.guarded,
                        w.combined,w.guarded,len(modes[0].states)))
            for mode in modes:
                mode.returned(i,status)
        for mode in modes:
            mode.retire()
        return tuple(out)
    return run


def paired():
    histories=[]
    for *_,lines in read_set('train'):
        for line in lines:
            seq=tuple((op,code) for op,code,_ in line)
            for i in range(1,len(seq)):
                if seq[i-1:i+1]==(('O',401),('O',200)):
                    histories.append(seq[:i+1])
                    break
    check(digest(histories)==json.loads((HERE/'seal371.json').read_bytes())['prefixes'])
    for line in histories:
        full=tuple((int(a.request(op)[0]=='POST'),status) for op,status in line)
        yield dict(full=full,lost=full[:-2]+((1,None),full[-1]),resumed=((0,200),))


def external(run):
    result={}
    for name in ('routine313','routine313b','routine313c','routine314','routine316'):
        rows=controls(name) if name=='routine316' else read(name)
        result[name]=[]
        for r in rows:
            calls=r['calls']
            check(calls[-1]['method']==0 and all(c['slot']==0 for c in calls))
            check(all(c['finish']<=d['start'] for c,d in zip(calls,calls[1:])))
            seq=tuple((c['method'],c['status']) for c in calls[:-1])
            result[name].append(run(seq+((0,None),))[-1])
    for h in paired():
        for k,history in h.items():
            result.setdefault(k,[]).append(run(history+((0,None),))[-1])
    return result


def trials(row,run):
    for group in LANES:
        rank=0
        for job in row[group]:
            calls=job['calls']
            yield [run(tuple((c['verb'],None if masked(rank+j,k) else c['status'])
                             for j,c in enumerate(calls))) for k in LOSSES]
            rank+=len(calls)


def main():
    run=replay()
    values=[digest(list(trials(r,run))) for r in series('316c')]
    tests=external(run)
    store('seal385c.json',dict(series=values,controls=digest(tests)))
    print('sealed',len(values),digest(values), {k:len(v) for k,v in tests.items()})


if __name__=='__main__':
    main()
