"""Evaluate the frozen 408 output. Bind other algorithms to the same histories."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
import json
from pathlib import Path

from capture403 import State, c, records, require
from guard402b import protect
from phase_graph_closure import Closure

HERE = Path(__file__).resolve().parent


def timing(control, measured):
    _, _, entered, received, read, end, _ = measured
    _, _, en0, _, read0, end0, _ = control
    for _, published, entry, seen, first, last, _ in (control, measured):
        require(0 <= published <= entry <= seen <= first <= last)
    require(control[0] is None)
    own = 0 < received < min(read, 250_000_000)
    paired = own and received < read0
    strict = paired and 0 < received-entered < read0-en0
    return (own, paired, strict), (received, read0, read, read-read0, end-end0,
                                   read0-en0, received-entered, read-received)


def distribution(rows):
    out = {}
    for key, times in zip(('at_executor','control_read','read','read_delta','return_delta',
                           'control_room','check','lead'), zip(*rows, strict=True), strict=True):
        seq = sorted(times)
        out[key] = [seq[(len(seq)*p-1)//100] for p in (50, 95, 100)]
    return out


def score(sources, rows):
    groups = defaultdict(lambda: defaultdict(Counter))
    delays = defaultdict(list)
    params = c.fit()
    tree = c.training()[0]
    graph = tree.freeze()
    robust = Closure(tree)

    def add(tags, one, two=None):
        for arm, (yes, ex, gain, lost, added, own, paired, strict) in one.items():
            if two is not None:
                ok, err, _, _, _, first, second, third = two[arm]
                yes &= ok
                ex |= err
                own &= first
                paired &= second
                strict &= third
            for tag in tags:
                dest = groups[tag][arm]
                dest.update(n=1, correct=int(yes), excluded=int(ex))
                if arm in ('full', 'loss'):
                    dest.update(own=int(yes and own), paired=int(yes and paired),
                                strict=int(yes and strict), ready=int(own),
                                earlier=int(paired), both=int(strict))
                if two is None and arm in ('loss', 'pooled'):
                    dest.update(gain=int(gain), lost=int(lost), added=int(added))

    for (name, key, lines), (lab, label, qs), traces in zip(sources, records(True), rows, strict=True):
        require((name, key) == (lab, label))
        shift = sha256(('403/'+key).encode()).digest()[0]
        waiting = defaultdict(deque)
        for side, (line, labels, history) in enumerate(zip(lines, qs, traces, strict=True)):
            full, loss = State(params, graph), State(params, graph)
            states = robust.initial
            for i, ((path, op, status), q, (ctl, f, y)) in enumerate(
                    zip(line, labels, history, strict=True)):
                target = 1 << q
                require(full.issue(i, op)[1] == f[0].coupled)
                graph_mask, pending = robust.issue(states, op)
                old = protect(loss.issue(i, op)[0], graph_mask)
                observed = None if (i+shift) % 32 < 4 else status
                full.returned(op, status)
                loss.returned(op, observed)
                states = robust.finish(pending, op, observed)
                masks = dict(full=f[0].coupled, loss=y[0].coupled, pooled=y[0].pooled, closure=old)
                item = {}
                for arm, mask in masks.items():
                    flags = False, False, False
                    if arm in ('full', 'loss'):
                        flags, stamps = timing(ctl, f if arm == 'full' else y)
                        delays[arm].append(stamps)
                    item[arm] = (mask == target, not mask & target, old != target and mask == target,
                                 old == target and mask != target, bool(old & target and not mask & target),
                                 *flags)
                tags = ['all', name, 'q'+str(q)]
                if not side:
                    tags.append('routine')
                if i and labels[i-1] != q:
                    tags.extend(['switch', 'to_q'+str(q)])
                add(tags, item)
                if not side:
                    waiting[path].append((op, item))
                elif waiting[path]:
                    op0, other = waiting[path].popleft()
                    require(op0 == op)
                    add(['pairs']+(['diff', 'pair_q'+str(q)] if q else []), item, other)
    reference = json.loads((HERE/'results403c.json').read_bytes())['results']
    for tag, arms in groups.items():
        check = reference[tag]['closure']
        require(all(arms['closure'][k] == check[k] for k in ('n','correct','excluded')))
    for tag in ('all','diff'):
        b = json.loads((HERE/'results403b.json').read_bytes())['pairs']['full/'+tag]
        current = groups['pairs' if tag == 'all' else tag]['full']
        require(all(current[k] == b[k] for k in ('n','correct','excluded')))
    return dict(groups=groups, ns={k:distribution(v) for k,v in delays.items()})
