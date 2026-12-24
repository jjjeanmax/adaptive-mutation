"""Post hoc negative control on series 92. No predictor is changed or evaluated live.

Both the affected classes and the two-second horizon were chosen after looking
at r06. A mask can only discard a singleton. It cannot fix a wrong class.
Archived times are reused and no latency claim for a modified model follows.
"""
from collections import Counter, defaultdict
from decimal import Decimal
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import sys
import tarfile

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(HERE))
from audit91 import FILE, DIGEST, PROFILES, anchors, check, read, rows, runs
from audit92 import METHODS

R05 = 'article2_r05_20261031T203231Z.tar.gz'
R05_SHA = 'bd095c4a9902eda6640983aefee5cfc4b9cadc57e87b62472d3b68c9ad4f99e2'
GAPS_SHA = 'd4a906ad61a2c7bfec11814f2ff0c75ef69c31729e528c7449df52768aeb8dec'
MODES = ('clean', 'loss', 'delay', 'jitter', 'joint', 'burst')
FIELDS = ('n', 'timely', 'excluded', 'ambiguous', 'late', 'timely_lost',
          'timely_gained', 'errors_hidden', 'late_hidden')


def masked(log):
    """Age counts consecutive equal raw answers at 50 ms, including all non-anchors."""
    previous = None
    age = 0
    out = []
    for lag, control, answer, weighted in log:
        check(type(answer) is int and answer in range(7) and type(lag) is int and lag > 0)
        age = age + 1 if answer == previous else 0
        previous = answer
        discard = age >= 40 and answer in (1, 4)
        out.append([lag, control, 6 if discard else answer, weighted])
    return out


def passes(n, timely, excluded):
    return n > 0 and 5 * timely >= 4 * n and 20 * excluded <= n


def classify(q, call, ontime):
    if call == 6:
        return 'ambiguous'
    if call != q:
        return 'excluded'
    return 'timely' if ontime else 'late'


def compare(log, ts, qs, cells):
    for (q, _, valid, a), (q2, _, valid2, b) in zip(
            anchors(log, ts, qs), anchors(masked(log), ts, qs), strict=True):
        check((q, valid) == (q2, valid2))
        old = classify(q, a[1], valid)
        new = classify(q, b[1], valid)
        c = cells[q]
        c['n'] += 1
        c[new] += 1
        if new != old:
            check(new == 'ambiguous')
            c[{'timely': 'timely_lost', 'excluded': 'errors_hidden', 'late': 'late_hidden'}[old]] += 1


def summarize(mode, records):
    result = read(mode + '92_result')
    digest = sha256((HERE / (mode + '92_trace.json')).read_bytes().replace(b'\r\n', b'\n')).hexdigest()
    check(digest == result['trace'])
    log = rows(mode, 92, METHODS, records)
    profiles = {p: [Counter(dict.fromkeys(FIELDS, 0)) for _ in range(6)] for p in PROFILES}
    for uid, (p, ts, qs) in records.items():
        compare(log[uid], ts, qs, profiles[p])
    total = Counter()
    before = after = 0
    for p, cells in profiles.items():
        base = result['profiles'][p]['support']['cut']
        for q, c in enumerate(cells):
            check(c['n'] == base['denominators'][q])
            check(c['timely'] + c['timely_lost'] == base['timely'][q])
            check(c['excluded'] + c['errors_hidden'] == base['excluded'][q])
            check(c['ambiguous'] - c['timely_lost'] - c['late_hidden'] - c['errors_hidden']
                  == base['ambiguous'][q])
            check(sum(c[k] for k in ('timely', 'ambiguous', 'excluded', 'late')) == c['n'])
            total.update(c)
            c['pass_before'] = q in base['pass_both']
            c['pass_after'] = passes(c['n'], c['timely'], c['excluded'])
            before += c['pass_before']
            after += c['pass_after']
    check(total['n'] == 25920 and before == result['r06']['support']['cut_passes'])
    return dict(trace_sha256=digest, total=total, pass_before=before, pass_after=after,
                by_profile_q0_to_q5=profiles)


def bounded_segments(refs):
    """Only intervals delimited by consecutive changes, including the first start."""
    last = None
    for ref in refs:
        t = Decimal(str(ref['time_s']))
        q = ref['state']
        if last == q:
            continue
        if last is not None:
            check(t > start)
            yield start, t, last
        last, start = q, t


def density(root):
    # Reuse the locked descriptive projection only. These groups are computed
    # offline over whole runs and never passed into the counterfactual mask.
    sys.path.insert(0, str(LAB))
    from phase_gaps import Routine
    from phase_observations import observe
    from phase_order import _code, _groups
    vocab = (LAB / 'phase_replay/gaps/selection.json').read_bytes().replace(b'\r\n', b'\n')
    check(sha256(vocab).hexdigest() == GAPS_SHA)
    lex = Routine(json.loads(vocab)['words'])
    metadata = {}
    groups = defaultdict(list)
    for name, file, digest, expected in [('r05', R05, R05_SHA, 108), ('r06', FILE, DIGEST, 216)]:
        path = root / file
        check(sha256(path.read_bytes()).hexdigest() == digest)
        totals = Counter()
        fields = defaultdict(set)
        with tarfile.open(path) as arc:
            for member in arc:
                if not (member.isfile() and '/runs/' in member.name and member.name.endswith('.json')):
                    continue
                r = json.load(arc.extractfile(member))
                totals['runs'] += 1
                totals['all_available'] += int(r['source_status'] == dict.fromkeys(
                    ('http', 'flow', 'auth'), 'available'))
                totals['one_clock'] += int(r['clock'] == 'common_monotonic_in_one_process')
                events = sorted(r['events'], key=lambda e: (e['occurred_s'], e['received_s']))
                prior = None
                for e in events:
                    source = e['source']
                    totals[source] += 1
                    fields[source].update(e)
                    if source in ('auth', 'flow') and prior == 'http':
                        totals['http_before_' + source] += 1
                    prior = source
                if name == 'r05' and r['split'] != 'train':
                    continue
                label = 'r05_train' if name == 'r05' else r['profile']
                totals['used_for_density'] += 1
                seq = sorted((e['occurred_s'], _code(observe(e)[1], False)) for e in events)
                residual = [lex.partition(g)[0] for g in _groups(seq, .020)]
                starts = [Decimal(str(g[0][0])) for g in residual if g]
                for a, b, q in bounded_segments(r['truth']):
                    n = sum(a <= s < b for s in starts)
                    groups[label, q].append((b - a, n))
        check(totals['runs'] == expected)
        metadata[name] = dict(sha256=digest, totals=totals,
                              fields={key: sorted(v) for key, v in fields.items()})
    table = {}
    for (p, q), items in groups.items():
        seconds, counts = zip(*items)
        table.setdefault(p, {})[str(q)] = dict(intervals=len(items),
                median_s=str(median(seconds)), median_residual_groups=median(counts))
    return dict(source_audit=metadata, residuals_by_profile_and_class=table,
                dictionary_sha256=GAPS_SHA)


def calculate(root):
    records = runs(root)
    return dict(status='post_hoc_negative_control_only', input='support92',
                masked_classes=[1, 4], min_age_ticks=40, tick_ms=50,
                archived={m: summarize(m, records) for m in MODES}, **density(root))


if __name__ == '__main__':
    folder, *flags = sys.argv[1:]
    check(flags in ([], ['--write']))
    result = calculate(Path(folder))
    if flags:
        with (HERE / 'diagnostic93.json').open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=1)
            f.write('\n')
    else:
        check(result == read('diagnostic93'))
    print('post hoc only | mode | passed before, after | timely lost, gained | errors masked')
    for m, r in result['archived'].items():
        t = r['total']
        print(m, r['pass_before'], r['pass_after'], t['timely_lost'], t['timely_gained'],
              t['errors_hidden'])
