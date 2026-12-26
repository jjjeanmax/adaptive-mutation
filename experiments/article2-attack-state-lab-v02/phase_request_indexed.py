"""Indexed passive receiver for the three estimates used by the consumer.

After a trusted close, compile the two object projections per method. Work on
the hot path does not depend on the number of possible objects. A lost
object is never reconstructed or committed. No label, result or continuation
link is available when answering a group.
"""
from phase_request_history import ALL, Query, key
from phase_request_recovery import Missing
from phase_request_series import Intake, Observer as Validator
from phase_request_resilient import Hint, recent
from phase_request_schedule import Observer as Scheduled


UNKNOWN = (ALL, ALL, ALL)
# No single answer at any time, including an empty intersection.
AMBIGUOUS = (ALL, ())


def compile_union(entries):
    """Compile the singleton of a union of schedule entries.

    Every expired answer only widens its fresh set. Hence any disagreement
    at fresh time is permanent. With consensus the only exceptions are the
    union of the inclusive widening intervals.
    """
    single = 0
    intervals = set()
    for _, fresh, old, spans in entries:
        mask = fresh.chosen
        if mask.bit_count() != 1 or single and mask != single:
            return AMBIGUOUS
        single = mask
        if old.chosen != mask:
            intervals.update(spans)
    if not single:
        return AMBIGUOUS
    merged = []
    for lo,hi in sorted(intervals):
        if merged and lo <= merged[-1][1]+1:
            merged[-1] = (merged[-1][0],max(merged[-1][1],hi))
        else:
            merged.append((lo,hi))
    return single,tuple(merged)


def resolve(schedule,tick):
    mask,intervals = schedule
    for lo,hi in intervals:
        if tick < lo:
            break
        if tick <= hi:
            return ALL
    return mask


def build(table,windows):
    result = {}
    for service,row in table.items():
        seen = recent(windows,service)
        if not seen.issubset(row) or -1 in seen or None in seen:
            raise ValueError('incomplete object partition')
        choices = []
        for method in (0,1):
            # None (a new object) and -1 (other known object) never repeat.
            same,other = [],[]
            for obj,pair in row.items():
                (same if obj in seen else other).append(pair[method])
            choices.append((compile_union(other+same),compile_union(other),compile_union(same)))
        result[service] = tuple(choices)
    return result


class Observer(Scheduled):
    """begin returns (base, method+service, method+service+repeat) per item.

    A Hint carries only available fields. Missing means neither retained
    field is known. Every answer is scoped to one validated request group.
    """

    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.index = {}
        self.hints = {}

    def _stop(self):
        self.index.clear()
        self.hints.clear()
        return super()._stop()

    def begin(self,tick,calls,*,complete):
        if type(calls) is not tuple or not 1 <= len(calls) <= 4096:
            self._stop()
            return (UNKNOWN,)*(len(calls) if type(calls) is tuple else 1)
        self.missing.clear()
        self.hints.clear()
        normalized = None
        for pos,x in enumerate(calls):
            if type(x) is Intake:
                continue
            if (type(x) not in (Hint,Missing) or not key(x.request) or not key(x.before)
                    or type(x) is Hint and (type(x.method) is not str or x.method not in ('GET','POST')
                        or type(x.service) is not int or x.service < 0
                        or x.repeated is not None and type(x.repeated) is not bool)):
                self._stop()
                return (UNKNOWN,)*len(calls)
            if normalized is None:
                normalized = list(calls)
            self.missing.add(x.request)
            if type(x) is Hint:
                self.hints[x.request] = x
            normalized[pos] = Intake(Query(x.request,x.before,0,'GET'),0)
        # Reuse the canonical group validator. Missing markers and zero
        # placeholders follow the same contract as the recovery observer.
        if normalized is not None:
            calls = tuple(normalized)
        answers = Validator.begin(self,tick,calls,complete=complete)
        self.hints.clear()
        if not self.valid:
            return (UNKNOWN,)*len(calls)
        return answers

    def _estimate(self,item):
        req,name,_,_ = item.query
        if req not in self.missing:
            value = super()._estimate(item).chosen
            return value,value,value
        self.votes[req] = ALL
        hint = self.hints.get(req)
        table = self.index.get(name)
        if hint is None or not table:
            return UNKNOWN
        options = table.get(hint.service,table[None])[hint.method=='POST']
        projected = resolve(options[0],self.last)
        enriched = projected if hint.repeated is None else resolve(options[1+hint.repeated],self.last)
        return ALL,projected,enriched

    def finish(self,links):
        pending = self.pending
        if not super().finish(links):
            return False
        for call in pending:
            self.index.pop(call.query.before,None)
        for name in {link.after for link in links}:
            table = self.ready.get(name)
            if table is not None:
                self.index[name] = build(table,self.windows[name])
        return True
