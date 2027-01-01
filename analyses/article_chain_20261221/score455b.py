"""Use validation labels only after sealing every mask and clock digest."""
from collections import defaultdict
from capture455 import require, WIDTH


def new(methods):
    return dict(n=0, seen=0, early=0, overlap=0, baseline_overlap=0,
                **{m:dict(h=0, e=0, timely=0, changed=0, spoiled=0, repaired=0)
                   for m in methods})


def score(records, arms, methods, inputs):
    labels = {(src,key):[[r[6] for r in line] for line in raw] for src,key,raw in inputs()}
    metrics = {arm:defaultdict(lambda:new(methods)) for arm in arms}
    for session, (src, key, outputs, clocks) in enumerate(records):
        truth = labels.pop((src, key))
        require(len(outputs) == sum(map(len, truth)))
        for (i,j,d,good,bad), clock in zip(outputs, clocks, strict=True):
            q = truth[j][i]
            require(type(q) is int and q in range(6))
            bit = 1 << q
            tags = ['all', src, f'q{q}', f'session_{session}', 'pair' if
                    i < min(map(len, truth)) else 'single']
            if j == 0:
                tags.append('routine')
            if 1 <= d <= WIDTH:
                tags.extend(('affected', f'lag_{d}', f'affected_q{q}',
                             f'affected_{src}', f'affected_session_{session}'))
                if j == 0:
                    tags.append('affected_routine')
            elif d:
                tags.append('lag_7')
            _, baseline, end, empty, base_overlap = clock[0]
            require(not empty and 0 <= baseline <= end)
            for arm, timing in zip(arms, clock[1:], strict=True):
                ready, read, done, seen, overlap = timing
                require(0 <= read <= done and ready >= 0 and (not seen or ready <= read))
                early = bool(seen and ready < min(baseline, read, 250_000_000))
                masks = bad if arm.endswith('_bad') else good
                delta = []
                for m, old, v in zip(methods, good, masks, strict=True):
                    h, e = v == bit, not v & bit
                    delta.append((m, h, e, early and h, old != v, e and bool(old & bit),
                                  not e and not old & bit))
                for tag in tags:
                    cell = metrics[arm][tag]
                    cell['n'] += 1
                    cell['seen'] += seen
                    cell['early'] += early
                    cell['overlap'] += overlap
                    cell['baseline_overlap'] += base_overlap
                    for m, h, e, timely, different, spoiled, repaired in delta:
                        w = cell[m]
                        w['h'] += h
                        w['e'] += e
                        w['timely'] += timely
                        w['changed'] += different
                        w['spoiled'] += spoiled
                        w['repaired'] += repaired
    require(not labels)
    return {arm:dict(v) for arm,v in metrics.items()}


def check(replay, saved, info, arms, methods):
    require(set(replay) == set(saved) == set(arms))
    for arm, group in saved.items():
        require(group.keys() == replay[arm].keys())
        require(group['all']['n'] == info['calls'])
        require(group['affected']['n'] == WIDTH * info['substitutions'])
        for d in range(1, WIDTH+2):
            require(group[f'lag_{d}']['n'] == info['substitutions'])
        for tag, cell in group.items():
            ref = replay[arm][tag]
            n = cell['n']
            require(cell.keys() == ref.keys() and n == ref['n'])
            require(0 <= cell['early'] <= cell['seen'] <= n)
            require(0 <= cell['overlap'] <= n and 0 <= cell['baseline_overlap'] <= n)
            require(cell['baseline_overlap'] == saved[arms[0]][tag]['baseline_overlap'])
            clean = saved[arm.removesuffix('_bad')][tag]
            for m in methods:
                w = cell[m]
                require(w.keys() == ref[m].keys() and all(
                    0 <= v <= n and (k == 'timely' or v == ref[m][k]) for k,v in w.items()))
                require(w['h'] + w['e'] <= n and w['spoiled'] + w['repaired'] <= w['changed'])
                require(w['e'] == clean[m]['e'] + w['spoiled'] - w['repaired'])
                require(max(0, cell['early'] + w['h'] - n) <= w['timely'] <=
                        min(cell['early'], w['h']))
                if tag == 'lag_7' or not arm.endswith('_bad'):
                    require(w['changed'] == 0)
        for total, partitions in (
                ('all', ('pair', 'single')), ('all', ('r04','r05')),
                ('all', (f'q{q}' for q in range(6))),
                ('all', (f'session_{i}' for i in range(48))),
                ('affected', (f'lag_{i}' for i in range(1, WIDTH+1))),
                ('affected', (f'affected_q{q}' for q in range(6))),
                ('affected', ('affected_r04','affected_r05')),
                ('affected', (f'affected_session_{i}' for i in range(48)))):
            parts = [group[p] for p in partitions if p in group]
            for k, v in group[total].items():
                if k in methods:
                    require(all(x == sum(p[k][j] for p in parts) for j,x in v.items()))
                else:
                    require(v == sum(p[k] for p in parts))
