"""Passive evidence from exact, validated service histories.

One instance per authenticated task version. A match with a historical
operation never certifies a mandate. The optional consensus output is an
experimental comparison only. No classification feeds back into the history.
"""
from collections import defaultdict
from types import MappingProxyType
from typing import NamedTuple

from phase_request_prepared_stream import PreparedStream
from phase_request_streaming import ALL, Estimate, Hint, identity
from phase_request_service_history import DEPTH

ROUTINE, CROSS = 1, 16


class Window(NamedTuple):
    method: str
    steps: tuple
    service: int


def window(method, service, tail):
    """Preserve equality of earlier services, including those unlike this one."""
    if not tail:
        return None
    ids = {}
    steps = tuple((m, c, ids.setdefault(s, len(ids))) for m, c, s in tail[-DEPTH:])
    return Window(method, steps, ids.setdefault(service, len(ids)))


class Support(NamedTuple):
    train: int = 0
    validation: int = 0
    ordinary: bool = False
    count: int = 0
    families: int = 0

    @property
    def archive(self):
        return self.train | self.validation

    @property
    def known(self):
        return self.archive | int(self.ordinary)

    @property
    def decisive(self):
        return (self.count >= 10 and self.families >= 3 and self.validation != 0
                and self.known in (ROUTINE, CROSS))


def fit(train, validation, ordinary):
    """Fit once, before issuing any evaluation output. Families count only in train."""
    rows = defaultdict(Support)
    families = defaultdict(set)
    for training, samples in ((True, train), (False, validation)):
        for key, label, family in samples:
            if type(label) is not int or not 0 <= label < 6:
                raise ValueError('bad development label')
            if key is None:
                continue
            row = rows[key]
            if training:
                families[key].add(family)
                rows[key] = row._replace(train=row.train | 1 << label,
                                         count=row.count + 1, families=len(families[key]))
            else:
                rows[key] = row._replace(validation=row.validation | 1 << label)
    for key in ordinary:
        if key is not None:
            rows[key] = rows[key]._replace(ordinary=True)
    return MappingProxyType(dict(rows))


class Comparison(NamedTuple):
    baseline: int = ALL
    always: int = ALL
    archived: int = ALL
    conditional: int = ALL
    consensus: int = ALL
    support: int = 0
    hidden: int = 0
    branched: int = 0


def compare(mask, key, table, *, hidden=False, branched=False):
    if type(mask) is not int or not 1 <= mask <= ALL:
        return Comparison()
    row = table.get(key, Support()) if key is not None else Support()
    always = mask | ROUTINE if mask & CROSS else mask
    archived = always if row.archive & ROUTINE else mask
    guarded = always if row.known & ROUTINE else mask
    # Deliberately test consensus only on ORIGINAL ambiguity. Do not narrow
    # a q4 that was just widened because of ordinary counterexamples.
    both = ROUTINE | CROSS
    if mask & both == both and key is not None and key.method == 'POST' and row.decisive:
        candidate = row.known
    else:
        candidate = guarded
    return Comparison(mask, always, archived, guarded, candidate, row.known,
                      int(hidden), int(branched))


class ConditionalStream(PreparedStream):
    """Observe the same sealed histories on both prepared and general paths."""

    def __init__(self, scope, *models, table, uncertainty=0):
        super().__init__(scope, *models, uncertainty=uncertainty)
        self._support = MappingProxyType(dict(table))
        self.comparisons = ()

    def _windows(self):
        if self._pending is not None:
            _, _, fields, choices, history, _ = self._pending
            field = fields[0]
            return [(window(field.query.method, field.service, history.tail), False, False)]
        _, fields, owners, choices = self._open
        result = []
        for field, choice in zip(fields, choices, strict=True):
            lane = identity(field)[1]
            single = owners[lane] == 1
            prev = self._past.get(lane)
            tail = prev.track.tail if single and prev is not None else ()
            hidden = type(field) is Hint
            method = field.method if hidden else field.query.method
            branch = (hidden and single and method == 'POST' and choice.question is not None
                      and choice.yes != choice.no and CROSS in (choice.yes, choice.no))
            result.append((window(method, field.service, tail), hidden, branch))
        return result

    def issue(self, cutoff, replies, *, trusted):
        self.comparisons = ()
        answer = super().issue(cutoff, replies, trusted=trusted)
        if not self.valid:
            return tuple(Estimate() for _ in answer)
        self.comparisons = tuple(
            compare(x.phases, key, self._support, hidden=hidden, branched=branch)
            for x, (key, hidden, branch) in zip(answer, self._windows(), strict=True))
        return tuple(x._replace(phases=z.conditional)
                     for x, z in zip(answer, self.comparisons, strict=True))
