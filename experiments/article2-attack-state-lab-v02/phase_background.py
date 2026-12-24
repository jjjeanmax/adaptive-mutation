"""Additional view of observed event groups after matching routine subsequences."""
from collections import Counter, defaultdict
from math import exp, log1p

from phase_order import _code, _groups, SequenceStream
from phase_rank import _word


def dictionary(standard):
    counts, families = Counter(), defaultdict(set)
    for family, events in standard:
        for group in _groups(events, .02):
            if len(group) < 4:
                continue
            word = tuple(_code(j, False) for _, j in group)
            counts[word] += 1
            families[word].add(family)
    return [list(w) for w in sorted(counts) if counts[w]>=10 and len(families[w])>=2]


def fragments(group, lookup):
    """Match disjoint substrings. Never join separate fragments across a match."""
    codes = tuple(k for _, k in group)
    i = start = 0
    while i < len(group):
        match = next((w for w in lookup.get(codes[i],()) if codes[i:i+len(w)]==w),None)
        if match is None:
            i += 1
            continue
        if start < i:
            yield group[start:i]
        i += len(match)
        start = i
    if start < i:
        yield group[start:]


def recent(groups, end, prefix):
    total = Counter()
    for group in groups:
        age = end-group[-1][0]
        if age > .6:
            continue
        for key,n in _word(group).items():
            total[prefix+'history_'+key] += n*exp(-age/.3)
            if age <= .2:
                total[prefix+'current_'+key] += n
            if age <= .08:
                total[prefix+'final_'+key] += n
    return {k:log1p(v) for k,v in total.items()}


class BackgroundStream:
    """Rank and size are not used to select which observations are routine."""
    def __init__(self, *, vocabulary, extra):
        if type(extra) is not bool or not isinstance(vocabulary,list):
            raise ValueError('bad projection')
        self.extra = extra
        self.lookup = defaultdict(list)
        for word in vocabulary:
            if type(word) is not list or len(word)<4 or any(_code(j, False)!=j for j in word):
                raise ValueError('invalid background sequence')
            self.lookup[word[0]].append(tuple(word))
        for words in self.lookup.values():
            words.sort(key=len,reverse=True)
        self.stream = SequenceStream(gap=.02,span=.6,ordered=True,sizes=False)

    def cut(self, scope, end, events, sources):
        features,status = self.stream.cut(scope,end,events,sources)
        if status in ('recovering','missing_source'):
            return {},status
        # The base representation is always retained. The bounded pre-roll
        # provides left context for groups belonging to the most recent 600 ms.
        history = self.stream.scopes[scope][1]
        groups = _groups(history,.02)
        features.update(recent(groups,end,'all_'))
        if self.extra:
            parts = (piece for g in groups for piece in fragments(g,self.lookup))
            features.update(recent(parts,end,'residual_'))
        return features,status

    def close(self, scope):
        self.stream.close(scope)
