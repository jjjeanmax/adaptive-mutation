"""Passive summaries of recent fragments, with per-fragment exposure normalization."""
from collections import Counter
from phase_background import BackgroundStream, fragments
from phase_order import _groups
from phase_rank import _word


def shares(pieces):
    features = {}
    for depth in (3,6):
        group = pieces[-depth:]
        sums = Counter()
        for part in group:
            for term,count in _word(part).items():
                sums[term] += count/len(part)
        features.update({f'share{depth}_'+term:total/len(group) for term,total in sums.items()})
    return features


class PaceStream(BackgroundStream):
    def __init__(self, *, vocabulary, normalized):
        super().__init__(vocabulary=vocabulary, extra=True)
        if type(normalized) is not bool:
            raise ValueError('invalid normalization flag')
        self.normalized = normalized

    def cut(self, scope, end, events, sources):
        row,status = super().cut(scope,end,events,sources)
        if self.normalized and status not in ('missing_source','recovering'):
            history = self.stream.scopes[scope][1]
            pieces = [p for g in _groups(history,.02) for p in fragments(g,self.lookup)
                      if end-p[-1][0]<=.6]
            row.update(shares(pieces))
        return row,status
