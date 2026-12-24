"""Passive, optional support from timestamped anonymous client returns."""
from phase_monitor import STEP, FIRST, code, require
from phase_recheck import RecheckMonitor, RecheckReceiver
from phase_schedule import Estimate, UNKNOWN

MODES = ('separate', 'pooled', 'denials', 'successes')
MAX_AGE = 4*STEP
MAX_GAP = 5*STEP
KEEP = MAX_AGE + 2*MAX_GAP


def validate(batch, tick):
    """Rows are [receipt_ns, recorded_ns, local_client_number, HTTP_status]."""
    require(type(tick) is int and tick >= FIRST and type(batch) is list)
    prev = 0 if tick == FIRST else (tick-1)*STEP
    for row in batch:
        require(type(row) is list and len(row) == 4 and all(type(v) is int for v in row))
        at, stamp, lane, status = row
        require(prev <= at < tick*STEP and 0 <= stamp <= at and lane >= 0 and 100 <= status <= 599)
        prev = at


def evidence(history, end):
    signals = set()
    for seq in history.values():
        if not seq or end-seq[-1][0] > MAX_AGE:
            continue
        for n, phase in ((2, 2), (3, 3)):
            tail = seq[-n:]
            if len(tail) < n or any(not STEP <= b[0]-a[0] <= MAX_GAP
                                    for a,b in zip(tail, tail[1:])):
                continue
            if all((s in (401,403) if phase == 2 else 200 <= s < 300) for _,s in tail):
                signals.add(phase)
    return signals.pop() if len(signals) == 1 else None


class Returns:
    """Track only recent records. Out-of-order arrivals never revise past estimates."""
    def __init__(self, mode):
        require(mode in MODES)
        self.mode = mode
        self.entries = {}

    def apply(self, ids, tick, current, onset, replies, batch, *, observed, available, final):
        validate(batch, tick)
        last, history = self.entries.get(ids, (tick-1, {}))
        require(last+1 == tick and all(type(v) is bool for v in (observed,available,final))
                and all(type(v) is int and 0 <= v <= UNKNOWN for v in (current,onset)))
        if not available:
            self.entries.pop(ids, None)
            return list(replies)
        first = tick*STEP-KEEP
        history = {lane:[r for r in seq if r[0] >= first]
                   for lane,seq in history.items() if seq[-1][0] >= first}
        for at, stamp, lane, status in batch:
            if stamp >= first:
                key = 0 if self.mode == 'pooled' else lane
                history.setdefault(key, []).append((stamp,status))
        for lane, seq in history.items():
            history[lane] = sorted(seq, key=lambda x:x[0])[-3:]
        if final:
            self.entries.pop(ids, None)
        else:
            self.entries[ids] = tick, history
        sig = evidence(history, tick*STEP) if observed else None
        if sig is None or self.mode == ('successes' if sig == 2 else 'denials'):
            return list(replies)
        result = []
        for request, q, reason in replies:
            if sig == 2 and q == 1 and (current, onset) != (1, 1):
                q, reason = UNKNOWN, 'competing'
            elif (q == UNKNOWN and reason == 'uncertain' and tick-request == 2
                  and {current, onset} - {UNKNOWN} == {sig}):
                q, reason = sig, 'observed'
            result.append(Estimate(request, q, reason))
        return result


class ReturnMonitor(RecheckMonitor):
    """Input is a standard observations row plus returns and returns_available."""
    def __init__(self, mode='separate'):
        super().__init__('confirm')
        self.returns = Returns(mode)

    def update(self, row):
        plain = dict(row)
        require('returns' in plain and type(plain.get('returns_available')) is bool)
        batch = plain.pop('returns')
        up = plain.pop('returns_available')
        validate(batch, plain.get('tick'))
        require(up or not batch)
        self.incoming = batch, up
        try:
            return super().update(plain)
        finally:
            self.incoming = None

    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = super().issue(row, ids, tick, status, answer, other, confidence, final)
        batch, up = self.incoming
        replies = self.returns.apply(ids, tick, code(answer.possible), code(other),
                                     msg['responses'], batch, observed=status == 'observed',
                                     available=up and all(row['sources'].values()), final=final)
        return dict(msg, mode=self.returns.mode, responses=[list(r) for r in replies])


class ReturnReceiver(RecheckReceiver):
    def __init__(self, mode='separate'):
        require(mode in MODES)
        super().__init__('confirm')
        self.mode = mode
