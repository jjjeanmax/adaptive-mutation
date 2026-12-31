"""Public case evidence. Descriptive finite-sample bounds only."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def optimum(features, targets):
    """Hindsight ceiling for a deterministic map constant within each group."""
    groups = defaultdict(Counter)
    for x, y in zip(features, targets, strict=True):
        groups[x][y] += 1
    return sum(max(counts.values()) for counts in groups.values())


def sensitivity(missing):
    # No challenge on the first opening. Do not assign the other two flags.
    labels = [0, 1, 1]
    return sorted(set(optimum([0, *bits], labels) for bits in product((0, 1), repeat=missing)))


def coverage(scores):
    """Range of hits across every binary completion of the missing risk flags."""
    known = [s > 750 for s in scores if s is not None]
    unknown = len(scores) - len(known)
    hits = [sum(known) + sum(b) for b in product((0, 1), repeat=unknown)]
    return dict(n=len(scores), observed=len(known), hits=sum(known), minimum=min(hits), maximum=max(hits))


def calculate():
    # 2500046/2023, paragraphs 78-91. The first reason is plausible only.
    a = dict(n=3, same_actor_shift_operation=optimum([0]*3, [0, 1, 1]),
             with_object=optimum([0, 1, 1], [0, 1, 1]),
             with_challenge_bounds=sensitivity(2))
    # 3200072/2021, paragraphs 19-24. Operational distinctions coded by the analyst.
    intents = ['initial', 'assignee', 'details', 'details', 'update']
    b = dict(n=len(intents), detailed=optimum([0]*5, intents),
             coarse=optimum([0]*5, [i == 'initial' for i in intents]),
             malicious_activity_established=0, policy_deviations=5)
    # First Circuit, 11-2031, pp. 10-17. One business, six payment orders.
    # Alternative reading of May 11 from the district record, p. 38.
    scores = (790, None, 720, 563, 785, None)
    c = dict(appellate=coverage(scores), transaction_only=coverage((*scores[:2], None, *scores[3:])),
             unrecovered_cents=58_885_126 - 24_340_683)
    if not (a['same_actor_shift_operation']==2 and a['with_object']==3 and
            a['with_challenge_bounds']==[2,3] and (b['detailed'],b['coarse'])==(2,4) and
            c['appellate']['maximum']==4 and c['transaction_only']['maximum']==5 and
            c['unrecovered_cents']==34_544_443):
        raise ValueError('inconsistent aggregate')
    return dict(case_a=a, case_b=b, case_c=c)


if __name__ == '__main__':
    data = calculate()
    path = HERE / 'results405a.json'
    if path.exists():
        if json.loads(path.read_bytes()) != data:
            raise ValueError('changed results')
    else:
        with path.open('x', encoding='utf8', newline='\n') as output:
            json.dump(data, output, indent=2, sort_keys=True)
            output.write('\n')
    print(data)
