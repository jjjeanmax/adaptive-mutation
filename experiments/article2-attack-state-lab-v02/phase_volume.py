"""Passive per-scope comparison of anonymous transfer volumes within each source."""
from collections import Counter
from phase_gaps import ms
from phase_onset import PairStream

SOURCES = ('http', 'flow')
SPANS = (.05, .2, .5, 1., 2.)
BASE_COLUMNS = 747
WIDTH = BASE_COLUMNS + len(SOURCES)*len(SPANS)*12


def relative(value, previous):
    """Signed octave difference, rounded down in magnitude. Zero is observed."""
    if value == previous:
        return 0
    hi, lo = max(value, previous), min(value, previous)
    power = min(16, (hi // lo).bit_length() - 1) if lo else 17
    return power if value > previous else -power


def summary(samples, end, span):
    # The reference distribution uses only this source in the past two
    # seconds. No clock origin, identifier or absolute size enters the model.
    left = round(end-span, 10)
    chunk = [(a, v) for a, v in samples if a >= left]
    if not chunk:
        return [0]+[-1]*11
    values = [v for a,v in chunk]
    current = values[-1]
    prior = [v for a,v in samples[:-1]]
    freq = Counter(values)
    count = len(values)
    changes = [relative(b, a) for a,b in zip(values, values[1:])]
    return [count, ms(end-chunk[-1][0]), len(freq)/count, freq[current]/count,
            max(freq.values())/count, relative(max(values), min(values)),
            sum(v < current for v in prior)/len(prior) if prior else -1.,
            sum(v == current for v in prior)/len(prior) if prior else -1.,
            relative(current,prior[-1]) if prior else -18,
            sum(x > 0 for x in changes), sum(x < 0 for x in changes),
            sum(a != b for a,b in zip(values,values[1:]))]


def features(history, end, *, constant=False):
    out = []
    for source in SOURCES:
        samples = [(a, 1 if constant else size) for a,s,size in history if s == source]
        for span in SPANS:
            out.extend(summary(samples, end, span))
    return out


class VolumeStream:
    """Attach relative counts to the historical recurrence branch when available."""
    def __init__(self, words, base, vocabulary):
        self.pair = PairStream(words, base, vocabulary)
        self.rows = {}

    def close(self, scope):
        self.pair.close(scope)
        self.rows.pop(scope, None)

    def cut(self, scope, t, batch, sources):
        status, y, z, onset = self.pair.cut(scope, t, batch, sources)
        if status == 'missing_source':
            self.rows.pop(scope, None)
            return status, y, z, onset, None
        raw = self.pair.core.core.state.stream
        tick, _, ready = raw.rows[scope]
        left = max(round(tick*.05 - 2., 10), (ready-16)*.05)
        new = [(e['occurred_s'], e['source'], e['bytes']) for e in batch if e['source'] in SOURCES]
        records = sorted((r for r in self.rows.get(scope, [])+new if r[0] >= left), key=lambda r:r[0])
        self.rows[scope] = records
        if z is not None and len(z) != BASE_COLUMNS:
            raise ValueError('incompatible recurrence vector')
        return status, y, z, onset, records if z is not None else None


def classify(heads, status, y, z, history, end, *, constant=False):
    if z is None:
        return heads['density'].score(y, status)
    if history is None:
        raise ValueError('missing volume history')
    return heads['volume'].score(z+features(history, end, constant=constant), status)
