"""Independent model of the two source-numbering rules, no imported peer code."""
from collections import Counter
from hashlib import sha256
from itertools import permutations, product
from pathlib import Path
import sys

FILES = {
    "m104/review_copy/record96.py":"982bfb777c9753692db96c1ddfa167a240b6c23b54ee628ff823d890011d6d80",
    "m96/final2/record96.py":"69080c646072e0329d0e81d43970de855ab2db10ff089c5068bb5b2227bca46d"
}


def enc(received, revision, tie=False):
    # One source. Distinct receive times. Tuple order is the receive order.
    # Source times reflect positions 1..5, except for the simultaneous control.
    rows = [(0 if tie else source, at, source) for at, source in enumerate(received)]
    ranked = rows if revision == 0 else sorted(rows)
    number = {key:i for i,(_,_,key) in enumerate(ranked, 1)}
    return [number[key] for key in received]


def accepted(seq, revision):
    return (seq if revision == 0 else sorted(seq)) == list(range(1, len(seq)+1))


def run(folder):
    for name,pin in FILES.items():
        data=(folder/name).read_bytes()
        if sha256(data).hexdigest()!=pin:
            raise ValueError('peer source changed, review before reusing the calculation')
    xs=list(range(1,6))
    result=Counter()
    for seq in permutations(xs):
        a,b,c=enc(seq,0),enc(seq,1),enc(seq,1,True)
        result.update(old_ok=accepted(a,0), new_ok=accepted(b,1), old_kept=a==list(seq),
                      new_kept=b==list(seq), tied_kept=c==list(seq),
                      mixed_fail=not accepted(b,0))
        for i in range(len(xs)):
            short=seq[:i]+seq[i+1:]
            result.update(before=accepted(enc(short,1),1),
                          after=accepted(b[:i]+b[i+1:],1))
    for seq in product(xs,repeat=5):
        if len(set(seq))<5:
            result.update(duplicate_rejected=not accepted(seq,1))
    expected=dict(old_ok=120,new_ok=120,old_kept=1,new_kept=120,tied_kept=1,
                  mixed_fail=119,before=600,after=120,duplicate_rejected=3005)
    if dict(result)!=expected:
        raise ValueError(result)
    print(dict(result))


if __name__=='__main__':
    run(Path(sys.argv[1]))
