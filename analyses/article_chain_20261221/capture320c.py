"""Two-source reconstruction. Exclude successful opening calls from the visible archive."""
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture320 as c
from capture320 import cap, check, digest, a, b
import phase_request_opening_ledger as alg
from phase_request_opening_ledger import Authorization, Receipt, OpeningLedger
from phase_request_single_extension import Call, Result, Seen

MILLI = 1_000_000
VARIANTS = ('both', 'late25', 'late100', 'late250', 'auth', 'client', 'wrong')
DEST = HERE/'forecasts320c.json'
p = cap.base.f.t.p


def pins():
    return {f.name: digest(f) for f in (HERE/'PLAN320C.md', Path(__file__), Path(c.__file__),
        Path(alg.__file__), Path(c.model.__file__), c.DEST, a.old.c.MODEL,
        Path(a.old.c.b.__file__), Path(b.__file__))}


def evidence(entries, variant):
    check(variant in VARIANTS)
    delay = int(variant[4:])*MILLI if variant.startswith('late') else 0
    queue = []
    for e in entries:
        if type(e) is Authorization:
            if variant != 'client':
                queue.append((e.stamp, e))
        elif variant != 'auth':
            receipt = e._replace(received=e.received + delay,
                                 before=e.after if variant == 'wrong' else e.before)
            queue.append((receipt.received, receipt))
    return iter(sorted(queue, key=lambda x:x[0]))


def observe(events, visible):
    ledger = OpeningLedger()
    event = next(events, None)
    for at, site, lane in visible:
        while event is not None and event[0] < at:
            ledger.register(event[1])
            event = next(events, None)
        yield ledger.first(at, site, lane)


def archive(root):
    totals = defaultdict(Counter)
    for rec in cap.a.ARCH.m.source(root):
        entries = []
        for e in rec['events']:
            if e['source'] == 'auth' and e['session_binding_status']=='actual_server_request_session':
                entries.append(Authorization(*p.support.identity(e), p.stamp(e), e['success']))
        for client in rec['clients']:
            r = client['actual_response_binding']
            stamp = p.ns(client['time_s'])
            entries.append(Receipt(r['request_id'], r['prior_session_id'], r['server_session_id'],
                                   stamp, stamp, 200 <= client['status'] < 300))
        # The split is only for evaluation. No hidden row supplies a field to observe().
        visible, held, next_index = [], {}, {}
        for e in rec['events']:
            if not p.direct(e):
                continue
            if e['method']=='POST' and e['path']=='/session' and e['status']==200:
                check(e['request_id'] not in held)
                held[e['request_id']] = e
                next_index[e['request_id']] = len(visible)
            else:
                visible.append((p.stamp(e), e['target_scope_id'], e['server_session_before_id']))
        check(visible == sorted(visible, key=lambda v:v[0]))
        grants = {e.token:e for e in entries if type(e) is Authorization}
        receipts = {e.token:e for e in entries if type(e) is Receipt}
        check(len(grants)+len(receipts) == len(entries))
        first = {}
        for t, site, lane in visible:
            first.setdefault(lane, (t, site))
        for name in VARIANTS:
            results = list(observe(evidence(entries, name), visible))
            count = totals[name]
            count['hidden'] += len(held)
            count['visible'] += len(visible)
            count['first_visible_use'] += sum(e['server_session_after_id'] in first for e in held.values())
            if name == 'both':
                for token,e in held.items():
                    auth, r = grants[token], receipts[token]
                    check(auth[:3] == r[:3] and auth.ok and r.ok and auth.stamp <= r.stamp)
                    j = next_index[token]
                    count['any_later_visible'] += j < len(visible)
                    count['receipt_before_any_next'] += j < len(visible) and r.received < visible[j][0]
                    hit = first.get(auth.after)
                    if hit is None:
                        count['no_use'] += 1
                    elif hit[1] != auth.site:
                        count['different_site'] += 1
                    elif hit[0] <= r.received:
                        count['not_early'] += 1
                    else:
                        count['aligned'] += 1
            taken = set()
            for item, (at, site, lane) in zip(results, visible, strict=True):
                if not item:
                    continue
                auth, receipt = item
                count['joined'] += 1
                e = held.get(auth.token)
                if (e is None or p.support.identity(e) != auth[:4] or auth.token in taken
                        or at <= p.stamp(e)):
                    count['wrong_or_not_earlier'] += 1
                    continue
                taken.add(auth.token)
                count['verified'] += 1
                count['same_time_as_http'] += auth.stamp == p.stamp(e)
                count['receipt_before_next_visible'] += receipt.received < visible[next_index[auth.token]][0]
                count['receipt_within_250ms'] += receipt.received - auth.stamp < 250*MILLI
                count['first_use_within_250ms'] += at - auth.stamp < 250*MILLI
    return totals


def scenario(source, loss, variant):
    """Split off independently recorded fields before any forecast. Do not recover size."""
    visible = tuple(c.omit(source, loss))
    missing = []
    for j in (0,1):
        if not loss & (1<<j):
            continue
        t, call = source[2*j][:2]
        ticket, success = source[2*j+1][:2]
        note, = source[2*j+2][5]
        missing.append(Authorization(call.token, call.before, ticket.after, str(call.service),
                                     t, success))
        missing.append(Receipt(*note))
    queries = [(at, str(q.service), q.before) for at,q,*_ in visible[::2]]
    return visible, list(observe(evidence(missing, variant), queries))


def restore(visible, recovered):
    """Rebuild only a historical prefix, with actual availability times of its receipts."""
    blocks = []
    notes = []
    for req, result in zip(visible[::2], visible[1::2], strict=True):
        at, call, _, _, _, messages = req
        blocks.append((at, call, result))
        notes.extend(messages)
    for event, r in recovered:
        call = Call(event.token, event.before, 'POST', int(event.site), c.model.OPEN)
        # 200 represents the success class in this study protocol. Byte count unknown.
        blocks.append((event.stamp, call, (Result(event.token, event.after, 200, False),
                                          True, None, True)))
        notes.append(a.ctrl.Note(*r))
    notes.sort(key=lambda x:x.received)
    for at, call, result in sorted(blocks, key=lambda x:x[0]):
        now = tuple(n for n in notes if n.received < at)
        notes = [n for n in notes if n.received >= at]
        yield at, call, tuple(Seen(x.token,x.after,x.received) for x in now), None, None, now
        yield result

def replay(stream, sub, setup, table):
    raw = list(a.old.c.b.issued(iter(stream), setup))
    base = [v.wide_second for v in a.old.answers(iter(stream), iter(raw), sub, table)]
    initial = b.capture(iter(stream), sub, iter(base))
    masks = [(row[-1] for row in rows) for rows in initial]
    answers = c.capture(iter(stream), masks)
    return {start:{req[1].token: row for req,row in zip(stream[::2], col, strict=True)}
            for start,col in zip(b.START, answers, strict=True)}


def run(root):
    origin = pins()
    setup = cap.base.f.model()
    table = json.loads(a.old.c.MODEL.read_bytes())['tables']['kind']
    prior = json.loads(c.DEST.read_bytes())['results']
    check(digest(c.DEST)=='626365d5dcf0e1c4096f705a36e44697e709a33011b6767bf325a725dbf67139')
    out = {}
    counts = defaultdict(Counter)
    for loss in range(8):
        columns = {s:{v:[] for v in VARIANTS} for s in b.START}
        baseline = {s:c.unpack(prior[s]['omitted'][str(loss)]) for s in b.START}
        for j, (order, kinds, step) in enumerate(a.old.c.b.cases()):
            source = tuple(a.old.c.b.observations('opened', order, kinds, step))
            sub = a.ctrl.historical_subtypes('opened', kinds, order)
            memo = {}
            for variant in VARIANTS:
                stream, predictions = scenario(source, loss, variant)
                joined = []
                for i, (event, raw) in enumerate(zip(predictions, stream[::2], strict=True)):
                    if event:
                        joined.append(event)
                        counts[f'{loss}/{variant}']['opened'] += 1
                    if i < len(predictions)-5:
                        continue
                    idx = 5*j + i-(len(predictions)-5)
                    check(idx % 5 == i - (len(predictions)-5))
                    if joined:
                        slot = tuple(joined)
                        if slot not in memo:
                            # Pure prefix calculations. For each query read only the
                            # answer at its own position in this replay, never revise it.
                            memo[slot] = replay(tuple(restore(stream, joined)), sub, setup, table)
                    for s in b.START:
                        answer = memo[slot][s][raw[1].token] if joined else baseline[s][idx]
                        columns[s][variant].append((answer[0], answer[2], answer[-1]))
        for s in b.START:
            for variant in VARIANTS:
                values = columns[s][variant]
                check(len(values)==2250)
                if variant in ('wrong','auth','client'):
                    check(values==[(x[0], x[2], x[-1]) for x in baseline[s]])
                out[f'{s}/{loss}/{variant}'] = c.prev.packed(values)
    check(pins()==origin)
    return dict(pins=origin, columns=['base','widen','combined'], recovery=counts,
                stored=out, secondary=archive(root))


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(cap.verify_or_write(DEST, run(Path(sys.argv[1])), len(sys.argv)==3))
