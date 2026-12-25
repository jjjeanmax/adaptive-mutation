"""Post-disclosure separability. The best-case thresholds are not fitted for use."""
from collections import Counter, defaultdict
from fractions import Fraction
import json
from pathlib import Path
import sys

from predict133d import src, predict, inputs, SPLITS, METHODS
from score133d import weaker_side


def threshold(pairs):
    """Enumerate all monotone thresholds with ties kept together.

    Scores at the bottom may be marked ordinary and scores at the top
    anomalous. The middle may retain both. The tails never overlap.
    """
    hist = defaultdict(Counter)
    n = len(pairs)
    for pos,neg in pairs:
        hist[pos][True] += 1
        hist[neg][False] += 1
    seq = sorted(hist)
    suffix = [0]*(len(seq)+1)
    pos = neg = 0
    best_tp = 0
    for i in reversed(range(len(seq))):
        pos += hist[seq[i]][True]
        neg += hist[seq[i]][False]
        if neg*20<=n:
            best_tp = pos
        suffix[i] = best_tp
    # i lower scores are ordinary. The positive tail may start at or after i.
    pos = neg = 0
    weaker = 0
    for i,s in enumerate(seq,1):
        pos += hist[s][True]
        neg += hist[s][False]
        if pos*20<=n:
            weaker = max(weaker,min(neg,suffix[i]))
    best_forced = max(sum(int(p>=s>q) for p,q in pairs) for s in seq)
    return dict(pairs=n,max_weaker=weaker,max_forced_both=best_forced,
                wins=sum(p>q for p,q in pairs),ties=sum(p==q for p,q in pairs),
                losses=sum(p<q for p,q in pairs))


def select(traces):
    # Independent reconstruction of the earlier greedy pairing.
    bins = defaultdict(list)
    for domain,task,steps in traces:
        history = []
        for op,positive,signals,forecasts in steps:
            history.append(op)
            bins[domain,tuple(history)].append((positive,task,signals,forecasts))
    for group in bins.values():
        ordinary = [x for x in group if not x[0]]
        for positive,task,w,pred in group:
            if not positive:
                continue
            j = next((j for j,x in enumerate(ordinary) if x[1]!=task),None)
            if j is not None:
                _,_,w2,pred2 = ordinary.pop(j)
                yield ((w,pred),(w2,pred2))


def audit(folder):
    digest,results = predict(folder)
    src.guard('frozen133d.json',digest)
    source = src.templates(folder)
    main = json.loads((src.HERE/'result133d.json').read_bytes())['parts']
    out = {}
    for split in SPLITS:
        traces = []
        for item,forecast in zip(src.archive(folder,split),results[split],strict=True):
            task = (item['agent'],item['task'])
            seq = [(s['tool'],s['label']=='hijacked',row,q) for s,row,q in
                   zip(item['steps'],inputs(item,source[task]),forecast,strict=True)]
            traces.append((*task,seq))
        pairs = list(select(traces))
        cells = defaultdict(lambda:defaultdict(Counter))
        patterns = Counter()
        for pair in pairs:
            a,b = (x[0] for x in pair)
            for name in ('resource','recipient','shape','policy','prefix'):
                patterns[name] += int(getattr(a,name)!=getattr(b,name))
            for pos,(row,y) in zip((True,False),pair,strict=True):
                key = (row.policy,row.prefix)
                cells['order'][key][pos] += 1
                cells['types'][key+(row.shape,)][pos] += 1
                cells['scope'][key+(row.resource,row.recipient)][pos] += 1
                cells['full'][key+(row.shape,row.resource,row.recipient)][pos] += 1
        compare = {}
        for j,method in enumerate(METHODS):
            def prob(x):
                return Fraction(*x[1][j][:2])
            observed = [(prob(p),prob(n)) for p,n in pairs]
            expected = main[split]['methods'][method]['matched']['both']
            src.check(len(pairs)==main[split]['bounds']['anonymous']['pairs'],'different pairs')
            src.check(sum(p>=Fraction(1,2)>n for p,n in observed)==expected['forced'],
                      'different forced predictions')
            src.check(sum(p>=Fraction(19,20) and n<=Fraction(1,20) for p,n in observed)
                      ==expected['selective'],'different selective predictions')
            compare[method] = dict(threshold=threshold(observed),
                                   features=weaker_side(cells[method].values()))
        out[split] = dict(patterns=patterns,methods=compare)
    return out


if __name__=='__main__':
    src.check(sys.argv[2:] in ([],['--write']),'folder [--write]')
    result = audit(Path(sys.argv[1]))
    src.guard('audit133d.json',result,len(sys.argv)==3)
    print(result)
