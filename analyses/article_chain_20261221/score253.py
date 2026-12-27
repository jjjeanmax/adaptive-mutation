"""Audit observer output, clocks, group completion and strict use deadlines."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import zlib

import live253 as x
import score250b as prior
from score250b import p, s, groups, median2, read, GAP
from live253 import HERE, digest, check, MODES, SIZES, ARMS
from live249 import UNKNOWN

OUT = HERE/'score253.json'
PIN = HERE/'records253.sha256'


def sealed():
    check(digest(x.OUT) == PIN.read_text(encoding='ascii').strip())
    data = read(x.OUT)
    check(x.pins() == data['pins'] == json.loads(x.LOCK.read_bytes()))
    check(data['original_delivery'] is data['corporate'] is None)
    check(len(data['records']) == 480 and len(data['optimized']) == 288)
    delta = data['clock']['delta_ns']
    check(sum(n for k, n in delta) == 20000 and all(k>=0 and n>0 for k, n in delta))
    return data


def concurrent(run, split, design, reverse, size, clocks, counts):
    trace, ledger = run
    width = len(zlib.compress(s.x.u.h.prev.b.z.BODY[:size]))
    bins, flat = Counter(), []
    for (submitted, issued, end, rows), group in zip(trace, design, strict=True):
        check(0 < submitted <= end and 0 < issued <= end and len(rows) == len(group))
        last = submitted
        arrival = -1
        for row in s.order(rows, reverse):
            k, a, b, _, life, begin, ready, checked, use, done, ok, left, right, n, mid, got = row
            check(all(type(z) is int for z in row[:10]+row[11:]))
            check(last <= begin <= ready <= use <= done <= end)
            check(begin <= mid <= ready if split else mid == -1)
            check(type(ok) is bool and n == width)
            if arrival > 0:
                check(got == arrival)
                counts['reused'] += 1
            elif got > 0:
                check(issued <= got and (mid if split else ready) <= got)
                arrival = got
                counts['first_copy'] += 1
                counts['before_ready'] += int(got < ready)
                clocks['transfer'].append(got-issued)
            if got == -1:
                check(checked == -1 and not ok)
                counts['no_copy'] += 1
            else:
                check(0 < got <= checked and ready <= checked <= use)
                check(ok == (done < life))
                clocks['actual_receipt'].append(got)
                clocks['actual_check'].append(checked)
                counts['expired_after_copy'] += int(not ok)
            check((left, right) == ((a, b) if ok else UNKNOWN))
            bins[k if ok else -1, left, right] += n
            last = done
        clocks['submitted'].append(submitted)
        clocks['issued'].append(issued)
        clocks['closing'].append(end-last)
        clocks['duration'].append(end)
        counts['groups'] += 1
        counts['late_group'] += int(arrival < 0)
        counts['issued_after_work'] += int(issued >= last)
        for row, (j, entry) in zip(rows, group, strict=True):
            check(tuple(row[:5]) == entry and j == len(flat))
            flat.append((row[15], row[:14]))
    check(sorted([k, *pair, v] for (k, pair), v in bins.items()) == ledger)
    return flat


def deadlines(archives, name, design, ref, rev, size):
    older, old, recent, last = archives
    times = prior.prior_limits(older, old, recent, name, design, ref, rev, size)
    for arm in ('plain', 'split', 'prepared'):
        observed = arm == 'prepared'
        comp = s.clock_rows(last[name+arm], 'scoped' if observed else arm, design, rev, size)
        if observed:
            check(all(a[1][:5] == b[1][:5] for a, b in zip(comp, ref, strict=True)))
        else:
            times = [min(t, row[8]) for t, (_, row) in zip(times, comp, strict=True)]
    return times


def score(tag, flat, times, refs, pairs, first, heads, totals, clocks):
    # All three arms have the same ordering of timing fields. Missing copies
    # are marked by -1 with hold=False and the full mask, never scored as early.
    mapped = dict(plain=flat['plain'], split=flat['split'], previous=flat['serial'],
                  whole=flat['whole'], group=flat['overlap'])
    pooled = defaultdict(lambda: defaultdict(Counter))
    delays = defaultdict(lambda: defaultdict(list))
    result = p.grade(tag, mapped, times, refs, pairs, first, heads, pooled, delays)
    out = {}
    for key, name in zip(('previous', 'whole', 'group'), ARMS[2:], strict=True):
        stats = out[name] = result[key]
        for field in ('all', 'first', *(f'q{i}' for i in range(6))):
            if field not in stats:
                continue
            c = stats[field]
            check(c['confirmed'] <= c['strict'] <= c['local'] <= c['own'] <= c['issued'])
        for k, row in stats.items():
            totals[tag+'/'+name][k].update(row)
        for k, seq in delays[tag+'/'+key].items():
            if k not in ('receipt', 'check'):
                clocks[tag+'/'+name][k].extend(seq)
    return out


def paired(flat, limits, refs, order, summary):
    for arm in ('whole', 'overlap'):
        remap = dict(plain=flat['plain'], split=flat['split'], group=flat['serial'], prepared=flat[arm])
        for k, row in prior.summarize(remap, limits, refs, order).items():
            for field, value in row.items():
                target = {'group': 'serial', 'prepared': arm}.get(field, field)
                summary[arm+'/'+k][target] += value


def audit(root):
    data = sealed()
    records = data.pop('records')
    counts = data.pop('optimized')
    archives = s.s.load()['records'], s.sealed()['records'], p.sealed()['records'], prior.sealed()['records']
    saved = s.s.r.previous.load()
    s.s.r.old.edge.order.provenance(root)
    clocks = defaultdict(lambda: defaultdict(list))
    totals = defaultdict(lambda: defaultdict(Counter))
    changes = defaultdict(lambda: defaultdict(Counter))
    copies = defaultdict(Counter)
    runs = {}
    for i, rec in enumerate(s.x.u.h.old.h.f.m.source(root)):
        refs = s.s.r.old.reference(rec)
        pairs, first = groups(refs)
        for mode in MODES:
            _, batches = s.x.u.h.inputs(rec, i, mode)
            raw, tags = map(s.x.u.h.old.unpack, saved['records'][f'{mode}/control/{i}'])
            frozen = s.s.r.old.decode(raw)
            check(len(refs) == len(frozen) == len(tags))
            design = s.expected(batches, frozen)
            pause = {j for j, t in enumerate(tags) if s.x.u.h.old.TAGS[t] in s.s.r.PAUSE}
            _, heads, _ = s.s.r.transition_sets(rec, refs, pause)
            for rev in range(2):
                for size in SIZES:
                    tag = f'{mode}/{rev}/{size}'
                    name = f'{i}/{tag}/'
                    n = counts.pop(name+'serial')
                    check(type(n) is int and 0 <= n <= len(design))
                    control = records[name+'serial'][0]
                    order = prior.ranks(control, rev)
                    flat = {arm: s.clock_rows(records.pop(name+arm),
                            'scoped' if arm=='serial' else arm, design, rev, size)
                            for arm in ARMS[:3]}
                    serial_clocks = clocks[tag+'/serial']
                    for sent, end, rows in control:
                        serial_clocks['issued'].append(sent)
                        serial_clocks['duration'].append(end)
                        serial_clocks['closing'].append(end-max(row[9] for row in rows))
                    for received, row in flat['serial']:
                        serial_clocks['actual_receipt'].append(received)
                        serial_clocks['actual_check'].append(row[7])
                    for arm in ARMS[3:]:
                        check(counts.pop(name+arm) == n)
                        key = tag+'/'+arm
                        flat[arm] = concurrent(records.pop(name+arm), arm=='overlap', design,
                                               rev, size, clocks[key], copies[key])
                    times = deadlines(archives, name, design, flat['serial'], rev, size)
                    runs[name[:-1]] = score(tag, flat, times, refs, pairs, first, heads,
                                             totals, clocks)
                    paired(flat, times, refs, order, changes[tag])
    check(not counts and not records and len(runs)==96 and len(totals)==24)
    for k, row in totals.items():
        check(row['all']['n']==6088 and row['pairs']['n']==524 and
              row['changes']['n']==108 and row['full']['n']==4)
        check(row['all']['issued']==(5609 if 'clean' in k else 5465))
    for k, row in copies.items():
        check(row['groups']==5120 and row['first_copy']+row['late_group']==5120)
        check(row['first_copy']+row['reused']+row['no_copy']==6088)
        check(row['no_copy']+row['expired_after_copy']==totals[k]['all']['expired'])
    passed = {}
    for size in SIZES:
        selected = [k for k in changes if k.endswith('/'+str(size))]
        check(len(selected)==4)
        passed[str(size)] = all(changes[k]['overlap/all_confirmed']['gain'] >
                                changes[k]['overlap/all_confirmed']['loss'] and
                                changes[k]['overlap/all_strict']['gain'] >=
                                changes[k]['overlap/all_strict']['loss'] for k in selected)
    for tag, tables in changes.items():
        for arm in ARMS[3:]:
            for field in ('strict', 'confirmed', 'local', 'own', 'local_check'):
                cell = tables[arm+'/all_'+field]
                check(cell['n']==6088 and cell['both']+cell['gain']==cell[arm])
                check(cell['both']+cell['loss']==cell['serial'])
                for option in ('serial', arm):
                    check(cell[option]==totals[tag+'/'+option]['all'][field])
    return dict(records=digest(x.OUT), metadata=data, timing=totals, runs=runs, paired=changes,
                copies=copies, improved=passed,
                prior=[digest(f) for f in (s.x.u.OUT, s.x.OUT, p.x.OUT, prior.x.OUT)],
                median2_ns={k: {field: median2(v) for field, v in d.items()} for k, d in clocks.items()})


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(s.s.r.verify_or_write(OUT, audit(Path(sys.argv[1])), len(sys.argv)==3))
