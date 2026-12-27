"""Audit 235 after data collection. No local extension or timed code executed."""
from base64 import b64decode
from collections import Counter, defaultdict, namedtuple
from itertools import groupby
import json
from pathlib import Path
import sys
import zlib

import live235 as h
from live235 import HERE, a, b, s, t, f, check, UNKNOWN, MODES, SIZES, LIMIT
from score233 import passed, percentile2, verify_or_write
from score234b import timeline

LOCK = '2c60867bc2957c2237ee38951d87b14987eccc3508756d357dd240f4a10ce6fd'
DEST = HERE/'score235.json'
Head = namedtuple('Head', h.HEAD)
Row = namedtuple('Row', h.ROW)


def load():
    check(a.c.digest(h.DEST) == LOCK)
    raw = zlib.decompress(b64decode(h.DEST.read_bytes().strip(), validate=True))
    data = json.loads(raw)
    check(data['pins'] == h.pins() and tuple(data['head']) == h.HEAD and tuple(data['row']) == h.ROW)
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records']) == 480)
    return data['records']


def check_row(r, d, arm, owner, forecast, width):
    plain = arm == 'plain'
    enabled = arm not in h.CONTROLS
    check(r.owner == owner and r.source == (owner if enabled else -1))
    check((r.sent_main, r.sent_fixed) == (forecast if enabled else UNKNOWN))
    check(r.length == width and d.arrived <= r.begin <= r.ready <= r.used <= r.done)
    check((r.half == -1) if plain else r.begin <= r.half <= r.ready)
    if enabled:
        check(r.half <= r.probe1 <= r.ready and r.hit in (0, 1, 2))
        if r.hit == 1:
            check(r.probe2 == -1 and r.selected == r.probe1)
        else:
            check(r.ready <= r.probe2 <= r.used)
            check(r.selected == (r.probe2 if r.hit == 2 else -1))
        if r.hit:
            check(d.published <= r.selected <= r.used)
    else:
        check(r.hit == 0 and r.probe1 == r.probe2 == r.selected == -1)
    check((r.main, r.fixed) == (forecast if r.hit and r.used < LIMIT else UNKNOWN))


def validate(run, arm, repeat, size, groups, owners, expected, serial):
    logs, bins = run
    width = len(zlib.compress(b.z.BODY[:size]))
    totals = Counter()
    flat = []
    for (header, entries), n in zip(logs, groups, strict=True):
        check(all(type(x) is int for x in header) and len(entries) == n)
        d = Head(*header)
        serial += 1
        check(d.serial == serial and d.arrived >= 0)
        check(0 <= d.sent <= d.closed <= d.issued <= d.bound <= d.chosen <= d.released)
        check(d.published == -1 if arm in h.CONTROLS else d.chosen <= d.published <= d.released)
        prior = d.arrived
        for row in (reversed(entries) if repeat else entries):
            check(all(type(x) is int for x in row) and prior <= row[4])
            prior = row[11]
        for j, entry in enumerate(entries):
            r = Row(*entry)
            idx = len(flat)
            check_row(r, d, arm, owners[idx][0], expected[idx], width)
            totals[j, (r.main, r.fixed)] += r.length
            flat.append((d, r, n, n-1-j if repeat else j))
    check(len(flat) == len(expected) == len(owners))
    check(sorted([j, *pair, v] for (j, pair), v in totals.items()) == bins)
    return serial, flat


def windows(r, plain, split):
    got = bool(r.hit) and 0 <= r.selected < r.used and r.done < LIMIT
    return got, got and r.selected < plain.used, got and r.selected < min(plain.used, split.used)


def summarize(rows, controls, refs, pairs, first, alt, times, by_cut, run_map, key):
    strict = []
    for i, ((d, r, n, pos), ref) in enumerate(zip(rows, refs, strict=True)):
        plain, split = (ctl[i][1] for ctl in controls)
        own, single, fast = windows(r, plain, split)
        limit = min(plain.used, split.used)
        tags = ['all', 'q'+str(ref[3]), 'multiple' if n>1 else 'single']
        if i in alt:
            tags.append('disputed')
        if i in first:
            tags += ['first', 'first_q'+str(ref[3])]
        if n>1:
            tags.append('leading' if not pos else 'following')
        if ref[5]:
            tags.append('edge')
        strict.append(fast)
        bit = 1 << ref[3]
        for cut, generated, mask in [('main', r.sent_main, r.main), ('fixed', r.sent_fixed, r.fixed)]:
            k = key+'/'+cut
            g = by_cut[k]
            right = mask == bit
            row = dict(n=1, correct=int(generated == bit), excluded=int(not generated & bit),
                       used_correct=int(right), used_excluded=int(not mask & bit),
                       first_hit=int(r.hit == 1), second_hit=int(r.hit == 2),
                       absent=int(not r.hit), own=int(own and right),
                       plain=int(single and right), timely=int(fast and right),
                       published=int(generated == bit and d.published < limit),
                       released=int(generated == bit and d.released < limit),
                       lost_before_stamp=int(generated == bit and d.published >= limit),
                       lost_after_stamp=int(generated == bit and d.published < limit and not (fast and right)),
                       lost_after_read=int(right and r.selected < limit and not fast),
                       missed_after_release=int(not r.hit and d.released < r.probe2),
                       relaxed=int(right and r.hit and r.selected <= min(limit, r.used) and r.done < LIMIT),
                       tie=int(right and (r.selected == limit or r.selected == r.used)),
                       expired=int(r.done >= LIMIT), unknown=int(mask == 63))
            for tag in tags:
                g[tag].update(row)
            run_map[k][-1][ref[3]].update(row)
        # Group observations recorded once. Worker costs recorded per operation.
        u = times[key]
        if pos == 0:
            for tag, v in [('send',d.sent),('close',d.closed-d.sent),
                           ('mark',d.bound-d.closed),('infer',d.chosen-d.bound),
                           ('publish',d.published),('release',d.released),
                           ('arrival',d.arrived), ('handover',d.published-d.chosen)]:
                u[tag].append(v)
        u['first_poll'].append(r.probe1)
        if r.hit:
            u['selected'].append(r.selected)
            u['stamp_to_read'].append(r.selected-d.published)
            u['margin'].append(limit-r.selected)
        for tag, v in [('plain_use',plain.used),('split_use',split.used),('use',r.used),
                       ('end',r.done),('cost_split',split.used-plain.used),
                       ('cost_use',r.used-plain.used),('cost_end',r.done-plain.done),
                       ('vs_split',r.used-split.used)]:
            u[tag].append(v)
    for q, left, right, _ in pairs:
        for cut in ('main','fixed'):
            g = by_cut[key+'/'+cut]
            x = getattr(rows[left][1], cut)
            y = getattr(rows[right][1], cut)
            both = x == 1 and y == 1 << q
            for tag in ('pair','pair_q'+str(q)):
                g[tag].update(n=1, used_correct=int(both),
                              timely=int(both and strict[left] and strict[right]))
    return strict


def audit(root):
    records, projections, alternatives = load(), s.load(), b.prev.load()
    stats = defaultdict(lambda: defaultdict(Counter))
    runs = defaultdict(list)
    times = defaultdict(lambda: defaultdict(list))
    flips = defaultdict(Counter)
    serial = 0
    for i, rec in enumerate(f.m.source(root)):
        groups = [len(list(g)) for _,g in groupby(f.m.incoming(rec), key=lambda x:x[0])]
        owners = timeline(rec)
        refs = t.prior.reference(rec)
        pairs, first = t.prior.groups(refs)
        for mode in MODES:
            prefix = f'{i}/{mode}'
            options = b.prev.cap.decode(alternatives.pop(prefix))
            alt = {j for j,x in enumerate(options) if x[2]}
            offset = (i+MODES.index(mode)) % len(h.ARMS)
            order = h.ARMS[offset:]+h.ARMS[:offset]
            saved = {}
            for repeat in range(2):
                for size in (SIZES[::-1] if repeat else SIZES):
                    batch = {}
                    for arm in (order[::-1] if repeat else order):
                        target = 'notice' if arm=='notice' else 'original'
                        expected = s.h.decode(projections[prefix+'/'+target])
                        if target == 'original':
                            check(expected == [r[:2] for r in options])
                        name = f'{prefix}/{repeat}/{size}/{arm}'
                        serial, batch[arm] = validate(records.pop(name), arm, repeat, size,
                                                      groups, owners, expected, serial)
                    controls = [batch[k] for k in h.CONTROLS]
                    for arm in h.ARMS[2:]:
                        key = f'{mode}/{size}/{repeat}/{arm}'
                        for cut in ('main','fixed'):
                            runs[key+'/'+cut].append([Counter() for _ in range(6)])
                        rows = batch[arm]
                        strict = summarize(rows, controls, refs, pairs, first, alt,
                                           times, stats, runs, key)
                        if repeat:
                            before = saved[size,arm]
                            for j, (old, new) in enumerate(zip(before, strict, strict=True)):
                                flips[f'{mode}/{size}/{arm}'].update(
                                    n=1, changed=int(old != new),
                                    singleton=int(rows[j][2]==1 and old != new))
                        else:
                            saved[size,arm] = strict
    check(not records and not alternatives and serial == 204800)
    for key, g in stats.items():
        check([g[x]['n'] for x in ('all','first','pair','disputed','single')] ==
              [6088,93,524,2744,4203])
        check(len(runs[key]) == 12)
        full = {str(i):row for i,row in enumerate(runs[key]) if all(x['n'] for x in row)}
        check(len(full) == 4)
        for name in ('correct','timely'):
            def successful(x):
                # Apply both the forecast and used-mask exclusion limits.
                return passed(x['n'], x[name], max(x['excluded'], x['used_excluded']))
            g[name+'_phases'] = [q for q in range(6) if successful(g['q'+str(q)])]
            g[name+'_runs'] = [i for i,row in full.items() if all(map(successful,row))]
    latency = {k:{name:[percentile2(v,50),percentile2(v,95)] for name,v in record.items()}
               for k,record in times.items()}
    return dict(records=LOCK, script=a.c.digest(Path(__file__)), stats=stats, runs=runs,
                doubled_median_p95_ns=latency, repeat=flips, original_delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, audit(Path(sys.argv[1])), len(sys.argv)==3))
