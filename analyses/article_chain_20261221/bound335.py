"""Independent arithmetic for the 332 paired challenge. No training or traffic."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from score332 import check, verify


def audit(root):
    db = verify(root)
    try:
        # Join on identical visible bytes instead of the hidden pair number.
        stimulus = dict(db.execute('select j,pair from stimulus'))
        saved = dict(db.execute('select j,saved from outcome where arm=0'))
    finally:
        db.close()
    by_input = defaultdict(dict)
    for j,_,_,order,kind,_,case,_ in json.loads((root/'keys.json').read_bytes()):
        if case in ('base','twins'):
            a = 0 if order==kind else kind.bit_length()-1
            b = kind.bit_length()-1 if order==kind else 0
            check(case not in by_input[stimulus[j]])
            by_input[stimulus[j]][case] = (a if case=='base' else b,saved[j])
    counts = Counter()
    for pair in by_input.values():
        (a,u),(b,v) = pair['base'],pair['twins']
        check(u==v and u is not None)
        counts[a,b]+=1
    check(counts==Counter({(0,0):192,(0,3):192,(0,5):192,(3,0):192,(5,0):192}))
    # Count the unavoidable failures on the rare side OR exclusions of q0.
    # This is an upper bound on the number of still identical, discordant pairs.
    limit = 0
    exact = 0
    for side in (0,1):
        for q in (0,3,5):
            n = sum(v for roles,v in counts.items() if roles[side]==q)
            exact += n//20
            limit += n//20 if q==0 else n//5
    # Construct a feasibility witness over abstract rows, not a learned rule.
    # In each orientation leave 52 discordant pairs unresolved by new data.
    # Of those choose 14 rare singletons, 9 routine singletons, 29 ambiguous.
    score = defaultdict(Counter)
    left = 0
    for (a,b),n in counts.items():
        masks = [(1<<a,1<<b)]*n
        if a!=b:
            common = [1<<max(a,b)]*14+[1]*9+[(1<<a)|(1<<b)]*29
            masks[:len(common)] = [(m,m) for m in common]
            left += len(common)
        for row in masks:
            for side,q in enumerate((a,b)):
                score[side,q].update(n=1,correct=int(row[side]==1<<q),
                                      excluded=int(not row[side]&(1<<q)))
    check(left==limit and all(5*t['correct']>=4*t['n'] and 20*t['excluded']<=t['n']
                              for t in score.values()))
    different = sum(v for (a,b),v in counts.items() if a!=b)
    return dict(pairs=len(by_input),different=different,
                max_correct_without_signal=2*counts[0,0]+exact,
                max_unresolved=limit,necessary=different-limit,
                example={f'{a}/q{b}':v for (a,b),v in score.items()})


if __name__=='__main__':
    print(json.dumps(audit(Path(sys.argv[1])),sort_keys=True))
