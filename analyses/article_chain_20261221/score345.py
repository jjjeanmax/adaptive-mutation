"""Only after a distinct freeze. Reference roles are available only here."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capture345 as c
from capture345 import HERE, ARMS, p, g, r, H, check, OUT
from score294 import metadata

DEST = HERE/'scores345.json'


def measure(count, ans, q, base, window=False):
    bit = 1 << q
    check(0 < ans <= 63 and 0 <= q < 6)
    count['n'] += 1
    count['exact'] += ans == bit
    count['excluded'] += not (ans & bit)
    count['multiple'] += ans.bit_count() > 1
    count['new'] += bool(base & bit) and not (ans & bit)
    count['gain'] += ans == bit and base != bit
    count['loss'] += ans != bit and base == bit
    count['positive_exact'] += window and ans == bit


def passed(t):
    return t['n'] > 0 and 5*t['exact'] >= 4*t['n'] and 20*t['excluded'] <= t['n']


def readings(doc, before):
    totals, repeat, features = (defaultdict(Counter) for _ in range(3))
    for (name, rows), (label, refs), (key, saved) in zip(
            doc['rows'], p.reference(), before['rows'], strict=True):
        check(label == name == key)
        for new, prior in zip(rows, saved, strict=True):
            j, flags, denied, run, aligned, tie, answers = new
            pos, k, service, old_tie, prev = prior
            check(pos == j and tie == old_tie and denied == (k == 'denied'))
            for view, phases in refs.items():
                stem = name+'/'+view
                q = phases[j]
                subset = name == 'r08' and service == 'denied'
                groups = [stem] + (['56/'+view] if subset else [])
                info = features[stem]
                info.update(n=1, denied=denied, triple=denied and flags == 7,
                            different=answers[1] != answers[7], tie=tie, other_site=not aligned)
                for grp in groups:
                    for arm, ans in zip(ARMS+('344a',), answers+[prev[2]], strict=True):
                        for suffix in ('', '/q'+str(q)):
                            measure(totals[grp+'/'+arm+suffix], ans, q, answers[0])
                if subset:
                    check(q in (0, 3) and denied and answers[1] == answers[2])
                    for alt in (0, 3):
                        measure(repeat[view+'/alternate'], answers[1], alt, answers[0])
                    for n in range(1, 21):
                        for arm, val in [('frozen', answers[1]), ('two', 1 if n == 1 else 8)]:
                            measure(repeat[view+'/'+arm+'/q'+str(q)], val, q, answers[0])
    for i, row in enumerate(doc['normal']):
        for name, ans in zip(('frozen', 'two'), row, strict=True):
            measure(repeat['routine/'+name], ans, 0, 1)
    check(totals['56/primary/base']['n'] == 56 and len(doc['normal']) == 21)
    return dict(counts=totals, repeat=repeat, features=features)


def targets(record, refs, stored):
    previous = {}
    linked = {j for j, *rest in stored}
    hard = {j for j, _, service, *_ in stored if service == 'denied'}
    calls = (e for e in record['events'] if r.cap.p.direct(e))
    selected = set()
    for j, (e, item) in enumerate(zip(calls, refs, strict=True)):
        who = item[2]
        prev = previous.get(who)
        previous[who] = e
        if prev and prev['path'] == '/session' and prev['status'] == 200 and (
                e['method'] == 'GET' and
                (e['path'] == '/items' or e['path'].startswith('/items/'))):
            selected.add(j)
    check(hard <= linked <= selected)
    return selected, hard, selected - linked


def evaluate(doc, before):
    totals, tests, pairs = (defaultdict(Counter) for _ in range(3))
    refs = list(metadata(r.ROOT))
    groups = [targets(record, items, prior[1]) for record, (items, *_), prior in zip(
        r.cap.a.ARCH.m.source(r.ROOT), refs, before['rows'][-12:], strict=True)]
    check([sum(len(g[k]) for g in groups) for k in range(3)] == [609, 56, 7])
    by_mode = {}
    for mi, mode in enumerate(r.cap.MODES):
        ok = defaultdict(set)
        for i, ((items, edges, _, ref), record, (reads, hard, lost)) in enumerate(
                zip(refs, doc['records'], groups, strict=True)):
            raw = bytes.fromhex(record[mi])
            check(len(raw) == 4*len(items))
            base = raw[::4]
            for k, arm in enumerate(ARMS[:4]):
                col = raw[k::4]
                if not mi:
                    check(all(col[j] == row[k] for j, *_, row in doc['rows'][552+i][1]))
                    check(all(col[j] == 63 for j in lost))
                for view, phases in ref.items():
                    key = view+'/'+arm
                    six = [Counter() for q in range(6)]
                    for j, (ans, q) in enumerate(zip(col, phases, strict=True)):
                        pos = items[j][0] < items[j][1]
                        measure(six[q], ans, q, base[j], pos)
                        if j in reads:
                            for subset in ['609']+(['56'] if j in hard else [])+(['7'] if j in lost else []):
                                label = key+'/'+subset
                                measure(totals[label], ans, q, base[j], pos)
                                measure(totals[label+'/q'+str(q)], ans, q, base[j], pos)
                                if not mi:
                                    measure(totals[label+'/clean'], ans, q, base[j], pos)
                    for q, row in enumerate(six):
                        if row:
                            totals[key+'/q'+str(q)].update(row)
                            totals[key].update(row)
                            if not mi:
                                totals[key+'/clean'].update(row)
                    if i in r.cap.FULL:
                        check(all(six))
                        ok[key].update([i] if all(map(passed, six)) else [])
                        for q, row in enumerate(six):
                            tests[key]['failed_q'+str(q)] += not passed(row)
                    for q, x, y, _ in edges:
                        check(phases[x] == 0 and phases[y] == q)
                        exact = col[x] == 1 and col[y] == 1 << q
                        pos = all(items[j][0] < items[j][1] for j in (x, y))
                        for group in (key, key+'/q'+str(q)):
                            pairs[group].update(n=1, exact=exact, positive_exact=pos and exact,
                                                clean=int(mi == 0), clean_exact=mi == 0 and exact)
        for key, ids in ok.items():
            baseline = ok[key.split('/')[0]+'/base']
            tests[key].update(records=len(ids), modes=len(ids) == 4, regressed=len(baseline-ids),
                              improved=len(ids-baseline), clean=len(ids) if not mi else 0)
        by_mode[mode] = {k: sorted(ids) for k, ids in ok.items()}
    for key in tests:
        check(totals[key]['n'] == 298312 and pairs[key+'/q3']['n'] == 147)
    for text in doc['routine']:
        for j, x in enumerate(raw := bytes.fromhex(text)):
            measure(totals['routine/'+ARMS[j % 4]], x, 0, raw[j-j % 4])
    return dict(totals=totals, gates=tests, pairs=pairs, by_mode=by_mode)


def score(pin):
    check(H(OUT.read_bytes()) == pin)
    doc = json.loads(zlib.decompress(OUT.read_bytes()))
    check(doc['pins'] == c.pins())
    prior = json.loads(zlib.decompress(p.OUT.read_bytes()))
    result = dict(pin=pin, training=doc['counts'], table=doc['table'],
                  readings=readings(doc, prior), archive=evaluate(doc, prior))
    check(H(OUT.read_bytes()) == pin and doc['pins'] == c.pins())
    return result


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    seal = json.loads((HERE/'seal345.json').read_bytes())['sha256']
    check(sys.argv[1] == seal)
    raw = (json.dumps(score(seal), sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[2:]:
        with DEST.open('xb') as f:
            f.write(raw)
    check(DEST.read_bytes() == raw)
    print(H(raw))
