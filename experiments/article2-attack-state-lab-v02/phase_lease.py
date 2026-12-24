"""Passive provisional indication and a separate, unchanged final response stream."""
from phase_linked_return import LinkedMonitor
from phase_monitor import ALL, STEP, View, code, key, require
from phase_recheck import RecheckMonitor, RecheckReceiver

RULES = {'fill50': (True, STEP), 'fill100': (True, 2*STEP),
         'prefer50': (False, STEP), 'prefer100': (False, 2*STEP)}


class LeaseMonitor(LinkedMonitor):
    """Emit the optional current indication in the same envelope as confirm."""
    def issue(self, row, ids, tick, status, answer, other, confidence, final):
        msg = RecheckMonitor.issue(self, row, ids, tick, status, answer, other, confidence, final)
        batch, up = self.incoming
        quick = self.linker.apply(ids, tick, code(answer.possible), code(other),
                                  msg['responses'], row['events'], batch,
                                  observed=status == 'observed', up=up,
                                  available=all(row['sources'].values()), final=final)
        direct = any(start == tick for start, _, _ in msg['responses'])
        hint = None if direct else next((q for start, q, _ in quick if start == tick), None)
        return dict(msg, mode='lease', preview=hint, returns_available=up)


class LeaseReceiver:
    """Hold at most one provisional view per task, never renewing its original cut.

    A provisional result can be superseded by a response to the same or a newer
    request. A slower response to an older request cannot restore a retired view.
    At expiry return all phases, even if an older base result has a longer life.
    """
    def __init__(self, mode='fill50'):
        require(mode in RULES)
        self.fill_only, self.duration = RULES[mode]
        self.base = RecheckReceiver()
        self.pending = {}

    def current(self, session, task, now_ns):
        main = self.base.current(session, task, now_ns)
        hint = self.pending.get((session, task))
        if hint is None:
            return main
        if hint.reason == 'returns_unavailable' or now_ns < hint.expires_ns:
            return hint
        return View(ALL, 'preview_expired', hint.request_ns, hint.received_ns, hint.expires_ns)

    def receive(self, msg, received_ns):
        require(type(msg) is dict and msg.get('mode') == 'lease'
                and type(msg.get('returns_available')) is bool and 'preview' in msg
                and type(msg.get('responses')) is list and 'session' in msg and 'task' in msg)
        ids = key(msg)
        packet = dict(msg, mode='confirm')
        q = packet.pop('preview')
        up = packet.pop('returns_available')
        require(q is None or (type(q) is int and q in (2, 3) and up
                and packet.get('source') == 'observed' and packet.get('final') is False
                and all(type(r) is list and len(r) == 3 and r[0] != packet.get('tick')
                        for r in packet['responses'])))
        main = self.base.receive(packet, received_ns)
        old = self.pending.get(ids)
        if main.reason in ('delivery_gap', 'observation_ended', 'missing_source', 'recovering'):
            self.pending.pop(ids, None)
            return main
        if old is not None:
            if main.request_ns is not None and main.request_ns >= old.request_ns:
                del self.pending[ids]
            elif not up and old.reason == 'preview' and received_ns < old.expires_ns:
                self.pending[ids] = View(ALL, 'returns_unavailable', old.request_ns,
                                         old.received_ns, min(old.expires_ns, received_ns))
        if q is not None and (not self.fill_only or main.reason in ('uncertain', 'competing')):
            cut = packet['tick'] * STEP
            if received_ns < cut + self.duration:
                self.pending[ids] = View((q,), 'preview', cut, received_ns, cut + self.duration)
        return self.current(*ids, received_ns)
