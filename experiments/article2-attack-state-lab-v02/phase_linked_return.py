"""Passive prefix-only pairing of previously received service and client records."""
from collections import defaultdict

from phase_monitor import STEP, code, require
from phase_recheck import RecheckMonitor, RecheckReceiver
from phase_returns import validate, MAX_GAP
from phase_schedule import Estimate, UNKNOWN

LAG = 10_000_000
# Preserve competing records just outside either end of the eligible sequence.
WINDOW = 14*STEP + LAG
MODES = ('linked', 'link2', 'link3', 'unlinked', 'older', 'latest_link')


def signal(http, replies, end, *, linked=True, age=2*STEP):
    """Match within the delivered prefix only. Neither turn numbers nor roles are features."""
    lanes = defaultdict(list)
    for stamp, lane, status in replies:
        lanes[lane].append((stamp, status))
    found = set()
    for seq in lanes.values():
        tail = sorted(seq)[-3:]
        if len(tail) < 2 or end-tail[-1][0] > age:
            continue
        if all(z in (401,403) for t,z in tail[-2:]):
            phase, method, seq = 2, 'POST', tail[-2:]
        elif len(tail) == 3 and all(200 <= z < 300 for t,z in tail):
            phase, method, seq = 3, 'GET', tail
        else:
            continue
        if any(not STEP <= b[0]-a[0] <= MAX_GAP for a,b in zip(seq,seq[1:])):
            continue
        if linked:
            refs = []
            for t, status in seq:
                matches = [(u,verb,ref) for u,verb,z,ref in http
                           if z == status and 0 <= t-u <= LAG]
                if len(matches) != 1:
                    break
                stamp,verb,ref = matches[0]
                if ref is None or verb != method:
                    break
                if sum(z == status and 0 <= a-stamp <= LAG for a,_,z in replies) != 1:
                    break
                refs.append(ref)
            if (len(refs) != len(seq) or len({r[0] for r in refs}) != 1
                    or len({r[1] for r in refs}) != (1 if phase == 2 else 3)):
                continue
        found.add(phase)
    return found.pop() if len(found)==1 else None


class Linked:
    """Optionally answer a pending request on its own cut. Keep the base scheduler intact."""
    def __init__(self, mode='linked'):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, base, events, batch, *, observed, up, available, final):
        validate(batch,tick)
        require(all(type(v) is bool for v in (observed,up,available,final))
                and all(type(q) is int and 0 <= q <= UNKNOWN for q in (current,onset))
                and (up or not batch))
        last, http, replies, retired = self.entries.get(ids,(tick-1, [], [], set()))
        require(last+1 == tick)
        # A previously accelerated request must not be re-issued, even on a gap.
        pending = set(retired)
        out = []
        for start,q,why in base:
            if start in pending:
                pending.remove(start)
            else:
                out.append(Estimate(start,q,why))
        require(all(start > tick-2 for start in pending))
        if up and available:
            end = tick*STEP
            recent = end-WINDOW
            http = [e for e in http if e[0] >= recent]
            replies = [e for e in replies if e[0] >= recent]
            for e in events:
                if e['source'] == 'http' and e['occurred_ns'] >= recent:
                    ref = tuple(e['local_ref']) if 'local_ref' in e else None
                    http.append((e['occurred_ns'], e['method'], e['status'], ref))
            replies.extend((t,lane,z) for _,t,lane,z in batch if t >= recent)
            if observed and not final and not any(r.request == tick for r in out):
                age = 4*STEP if self.mode == 'older' else 2*STEP
                q = signal(http,replies,end,linked=self.mode!='unlinked',age=age)
                if (q is not None and {current,onset}-{UNKNOWN} == {q}
                        and self.mode != ('link2' if q==3 else 'link3')
                        and (self.mode!='latest_link' or current==q)):
                    out.append(Estimate(tick,q,'observed'))
                    pending.add(tick)
        else:
            http, replies = [], []
        if not available or final:
            require(not pending)
            self.entries.pop(ids,None)
        else:
            self.entries[ids] = tick,http,replies,pending
        return out


class LinkedMonitor(RecheckMonitor):
    """One task-local optional client channel with a common clock in nanoseconds."""
    def __init__(self, mode='linked'):
        super().__init__('confirm')
        self.linker = Linked(mode)

    def update(self, row):
        plain = dict(row)
        require('returns' in plain and type(plain.get('returns_available')) is bool)
        batch, up = plain.pop('returns'), plain.pop('returns_available')
        validate(batch, plain.get('tick'))
        require(up or not batch)
        self.incoming = batch,up
        try:
            return super().update(plain)
        finally:
            self.incoming = None

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row,ids,tick,status,answer,other,confidence,final)
        batch,up = self.incoming
        out = self.linker.apply(ids,tick,code(answer.possible),code(other),msg['responses'],
                                row['events'],batch,observed=status=='observed',up=up,
                                available=all(row['sources'].values()),final=final)
        return dict(msg,mode=self.linker.mode,responses=[list(r) for r in out])


class LinkedReceiver(RecheckReceiver):
    def __init__(self, mode='linked'):
        require(mode in MODES)
        super().__init__('confirm')
        self.mode = mode
