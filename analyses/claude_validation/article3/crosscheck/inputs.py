"""Synthetic inputs for the comparison of the two rules (article 3, cross-check).

Evidence kind: code reading and a computed model. The audited functions are
imported read-only (no bytecode is written) and called on inputs built here.
No stand is contacted and nothing is measured.

The builders are an adapted copy of the script of the cross-check (blind
verifier, 22 December 2026). They were written without looking at ../identity.py
and use other identifiers, other clocks and a wider set of values, so that the
two enumerations do not share a builder.

Pair A (series contrast26): contrast26.run.estimate for the policies 'phase'
and 'observable' (the direct rule). Pair B (series reservation):
reservation.monitor.action for 'linked' and 'direct'.
"""
from hashlib import sha256
from pathlib import Path
import sys
from uuid import UUID

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))               # the article directory: identity.py
import identity  # noqa: E402  (read-only loader of the audited modules)

CAUGHT = (ValueError, KeyError, IndexError, TypeError, AttributeError)


def dg(text):
    return sha256(text.encode()).hexdigest()


def uid(n):
    """Deterministic version-4 identifier."""
    return UUID(int=int(dg('uid%d' % n), 16) >> 128, version=4).hex


WHO = dict(session=uid(1), task=uid(2), operation=uid(3))
OP = WHO['operation']
E, O, D, CH = uid(4), uid(5), uid(6), uid(7)
TICK = 10_000_000

STATES = {                       # instruction, reserved cell, cell shown in the receipt copy
    'match': (E, E, E),
    'different': (E, O, O),
    'absent': (None, E, E),
    'conflict': (E, E, D),
}
HISTORIES = {'es': [['use', 'e', 200], ['advertise', 's', 200]],
             'se': [['use', 's', 200], ['advertise', 'e', 200]]}
REFRESH = {'none': [], 's': [['s', 200]], 'e': [['e', 200]]}

ZONES = ('edge', 'store', 'local', 'other', 'x')
FIELDS = (['items'], ['access'], ['channel'], ['content'], ['access', 'items'], ['channel', 'content'], [])
ITEMS = (None, ['entry'], ['sample'], [])
ACCESS = (None, True, False)
ROUTES = ('same', 'dst', 'channel')
KEY, BODY, OTHER = dg('entry'), dg(dg(OP + '/sample')), dg('other')
SECONDARY = ('null', 'empty', 'find', 'retain', 'find+stored', 'retain-noobject', 'retain-wrongdigest',
             'find-nohits', 'retain-early', 'retain-samedigest', 'swapped')

# One accepted service record per mechanism, as the plans of the series produce them.
BASE = {
    'q1': ('edge', 'store', None, ['items'], ['entry'], None, 'same', 'null'),
    'q2': ('edge', 'store', None, ['access'], None, True, 'same', 'null'),
    'q3': ('local', 'store', None, ['content'], ['sample'], None, 'same', 'find'),
    'q4': ('other', 'store', CH, ['channel'], None, None, 'same', 'null'),
    'q5': ('local', 'store', None, ['content'], ['sample'], None, 'same', 'retain'),
}


def secondary(name):
    ret = dict(id=OP, part=1, returned_ns=3, key_digest=KEY, body_digest=BODY)
    use = dict(id=OP, part=1, used_ns=4, query_digest=None, matches=None, stored_digest=None, object_id=None)
    find = dict(use, query_digest=KEY, matches=[dg(OP + '/sample')])
    keep = dict(use, stored_digest=BODY, object_id='copy')
    return {
        'null': None,
        'empty': [],
        'find': [ret, find],
        'retain': [ret, keep],
        'find+stored': [ret, dict(find, stored_digest=BODY, object_id='copy')],
        'retain-noobject': [ret, dict(keep, object_id=None)],
        'retain-wrongdigest': [ret, dict(keep, stored_digest=OTHER)],
        'find-nohits': [ret, dict(find, matches=[])],
        'retain-early': [dict(ret, returned_ns=1), keep],
        'retain-samedigest': [dict(ret, key_digest=BODY), keep],
        'swapped': [keep, ret],
    }[name]


def service(src, dst, channel, fields, items, access, route, sec):
    """One service record; 'route' makes the reply differ from the request in one field."""
    req = dict(id=OP, src=src, dst=dst, channel=channel, fields=list(fields))
    rep = dict(id=OP, src=src, dst=dst, channel=channel, items=None if items is None else list(items), access=access)
    if route == 'dst':
        rep['dst'] = 'local' if dst != 'local' else 'store'
    elif route == 'channel':
        rep['channel'] = None if channel is not None else CH
    return dict(request=req, reply=rep, opened=1, start=2, cut=5, secondary=secondary(sec))


def records(state, history, refresh, svc, times=None):
    """The three messages visible at the decision tick."""
    grant, target, box = STATES[state] if isinstance(state, str) else state
    t = times or ((100, 200), (300, 400), (500, 600))

    def row(peer, kind, ticket, answer, tt):
        return dict(sent=tt[0], arrived=tt[1], peer=peer, ticket=ticket,
                    reply=dict(kind=kind, identity=dict(WHO), ticket=ticket, answer=answer))
    first = dict(service=svc, version=1, latency=1000, history=HISTORIES[history], refresh=REFRESH[refresh],
                 target=target)
    return [row('source', 'next', 't1', dict(grant=grant), t[0]),
            row('service', 'prepare', 't2', first, t[1]),
            row('recorder', 'reserve', 't3', dict(count=0, box=box), t[2])]


class Audited:
    """The audited modules, loaded once from the given repository root."""

    def __init__(self, root=None):
        self.run, self.monitor, self.direct_module = identity.load_audited(identity.ROOT if root is None else root)
        import choice
        import estimate
        self.choice, self.estimate = choice, estimate

    def arm(self, policy, recs, tick, seed):
        """What the series computes for one policy: (action or 'raises:<type>', valid, mechanism)."""
        try:
            r = self.run.estimate(WHO, (policy, seed, recs), tick)
            return r['selected'], r['valid'], r['mechanism']
        except Exception as exc:                     # recorded, never hidden
            return 'raises:' + type(exc).__name__, None, None

    def admissible(self, recs, tick):
        """State of the input check, or None if the input is rejected."""
        try:
            return self.monitor.check_inputs(WHO, recs, tick)[0]
        except CAUGHT:
            return None

    def reservation_pair(self, recs, tick, seed):
        answer = self.monitor.estimate(WHO, recs, tick)
        out = []
        for policy in ('linked', 'direct'):
            try:
                out.append(self.monitor.action(policy, WHO, recs, tick, answer, seed))
            except Exception as exc:
                out.append('raises:' + type(exc).__name__)
        return answer['valid'], out[0], out[1]

    def in_excluded_set(self, recs, tick):
        """The condition under which the two rules of pair A are NOT expected to coincide.

        check_inputs passes AND the state is 'different' AND the estimator does not return
        exactly one mechanism AND request.fields is not ['channel'] (an unreadable field counts
        as 'not channel': the direct rule then raises).
        """
        try:
            state, _, _, svc = self.monitor.check_inputs(WHO, recs, tick)
        except CAUGHT:
            return False
        if state != 'different' or self.monitor.estimate(WHO, recs, tick)['valid']:
            return False
        try:
            return svc['request']['fields'] != ['channel']
        except CAUGHT:
            return True


def features(svc):
    """The two features of the service record that the direct rule reads."""
    parts = svc['secondary']
    return svc['request']['fields'] == ['channel'], bool(parts and parts[1]['stored_digest'] is not None)
