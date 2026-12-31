"""One replay with simultaneous finite control, exact automata and sealed inputs."""
import json
from itertools import product
from random import Random
from functools import lru_cache
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture385c as previous
from capture385c import (HERE, check, digest, store, read, series, trials, external,
                         ARMS, ALL, train, train_seal, ResponseModel)
from phase_dispatch_automaton import Language, Fallback, Observer
from phase_response_context import symbol
from phase_dispatch_language import extend

NEW=('raw','resume','robust','protected')


def brute(automaton, fallback, model):
    rng=Random(38504)
    checked=0
    for _ in range(120):
        n=rng.randrange(2,56)
        trail=[(m,rng.choice(sorted(automaton.codes[m]))) for m in
               (rng.randrange(2) for _ in range(n))]
        for i in rng.sample(range(n),min(n,3)):
            trail[i]=(trail[i][0],None)
        states=automaton.begin
        for m,s in trail:
            states=automaton.advance(states,m,s)
        a,b=[0,0],[0,0]
        # Include every category and a symbol not used in training.
        for codes in product(*[(200,401,404,409,503) if s is None else (s,) for m,s in trail]):
            h=()
            seq=[]
            for (method,_),status in zip(trail,codes,strict=True):
                h=extend(h,method,status,True)
                seq.append(symbol(method,status))
            for m,mask in enumerate(automaton._table.answers(h)):
                q,_=model.predict(seq[-16:],m)
                b[m] |= ALL if q==6 else 1<<q
                a[m] |= mask
            checked+=1
        check(tuple(a)==automaton.project(states))
        check(tuple(b)==fallback.answers(tuple(trail)))
    return checked


def factory():
    tables=train()
    check(train_seal(tables)==json.loads((HERE/'seal385b.json').read_bytes())['tables'])
    model=ResponseModel(read('response316'))
    automaton=Language(tables[-1])
    other=Fallback(model)

    @lru_cache(maxsize=1024)
    def run(sequence):
        o=Observer(automaton,other)
        out=[]
        for i,(m,status) in enumerate(sequence):
            out.append((*o.take(i,m),len(o.states)))
            o.returned(i,status)
        o.retire()
        return tuple(out)
    return run,automaton,other,model


def main():
    run,a,f,model=factory()
    checked=brute(a,f,model)
    print('compared',checked,'completions')
    seals=[digest(list(trials(r,run))) for r in series('316c')]
    tests=external(run)
    store('seal385d.json',dict(series=seals,controls=digest(tests),brute=checked,
                                bound=a.bound, nodes=f.size))
    print(digest(seals),a.bound,f.size)


if __name__=='__main__':
    main()
