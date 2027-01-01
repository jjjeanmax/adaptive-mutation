"""Verify the obstruction on R04 without exporting signatures or per-case records."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import records, require
from capture441c import fit


def check():
    model = fit()[1].table
    rows = []
    for (n,k,lines),(n2,k2,labels) in zip(records(),records(True),strict=True):
        require((n,k)==(n2,k2))
        if n!='r04':
            continue
        for line,truth in zip(lines,labels,strict=True):
            for i,q in enumerate(truth):
                if i and truth[i-1]!=q and q in (1,3):
                    rows.append((q,line[:i+1]))

    def signature(line,depth,bits):
        return (line[-1][1],tuple((op,None if bits&(1<<i) else code)
                                  for i,(_,op,code) in enumerate(line[-2:-depth-2:-1])))

    def collision(depth,bits):
        counts = {p:Counter(signature(line,depth,bits) for q,line in rows if q==p)
                  for p in (1,3)}
        overlap = counts[1].keys() & counts[3].keys()
        return [len(overlap),*(sum(counts[q][key] for key in overlap) for q in (1,3))]

    patterns = [collision(3,b) for b in range(8)]
    hidden = [collision(d,(1<<d)-1) for d in range(1,18)]
    require(patterns==[[0,0,0],[1,1,14]]*4)
    require(hidden==[[1,1,14]]*16+[[0,0,0]])
    outcomes = Counter()
    for q,line in rows:
        if q!=1:
            continue
        answers = Counter()
        for b in range(8):
            op,past = signature(line,3,b)
            answers[model.get((past[::-1],op),63)] += 1
        require(set(answers)<={2,8,63})
        outcomes[answers[2],answers[8],answers[63]] += 1
    require(outcomes=={(4,4,0):1,(0,0,8):2,(8,0,0):1,(4,0,4):1})
    source = json.loads((HERE/'results441d.json').read_bytes())['groups']['r04']['marginal']
    for q,n in [(1,5),(3,14)]:
        require(source['to_q'+str(q)]['n']==n and n<20)
    # A single all-hidden schedule is enough to witness impossibility.
    # No exclusion is allowed on either transition group; every shared
    # input must admit both labels. Thus q3 cannot achieve a single hit.
    for mask in range(1,64):
        if (mask & 2) and (mask & 8):
            require(mask!=8 and mask!=2)
    print('depth 3, input groups in common and events q1, q3 by missing-code bits',patterns)
    print('all codes hidden, first depth separating this pair of transition groups',len(hidden))
    print('(q1, q3, unknown) frequencies across 8 masks on q1',sorted(outcomes.items()))


if __name__=='__main__':
    check()
