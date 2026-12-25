"""Join the boundary experiment after reproducing the commitments."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys
import capture149b as trial
from capture149b import p, read, save, digest, check, HERE
from score149 import counts, changes, pair_counts, ref

PIN = 'f1bbc11a2306308d66b8820cc5f77d7bea1663bc54f85243fbc827de837e665e'


def summarize(rows, variants):
    """Report any failure of isolation at or after the masked registration."""
    counts = Counter(n=len(rows), intact_changed=0, lost_history_changed=0, boundary=0,
                     boundary_issued=0, target=0, neighbour=0, neighbour_changed=0)
    impacted = trial.affected(rows)
    stopped = trial.affected(rows, True)
    ticks = {r[0] for r, bad in zip(rows, impacted) if bad}
    for i, row in enumerate(rows):
        before, now = variants['intact'][i], variants['boundary'][i]
        counts['target'] += int(now[2])
        counts['boundary'] += int(impacted[i])
        counts['boundary_issued'] += int(impacted[i] and (now[0] != 63 or now[1]))
        counts['intact_changed'] += int(not impacted[i] and before != now)
        if not impacted[i] and row[0] in ticks:
            counts['neighbour'] += 1
            counts['neighbour_changed'] += int(before != now)
        if any(variants[f][i] != variants['lost'][i] for f in ('other','future')):
            counts['lost_history_changed'] += 1
        check(variants['lost'][i][1] == (not stopped[i]))
    return counts


def score(root, folder):
    check(digest(HERE / 'sealed149b.json') == PIN)
    lock = read('sealed149b')
    check(trial.pins() == lock['pins'])
    batches = list(trial.runs(root, folder))
    for kind, name, mode, rows, results in batches:
        check(lock['cases'].pop('/'.join((kind, name, mode))) == sha256(p.pack([rows, results])).hexdigest())
    check(not lock['cases'] and trial.pins() == lock['pins'])
    raw = list(p.m.source(root))
    stats, faults, pairs, diff = (defaultdict(Counter) for _ in range(4))
    for kind, name, mode, rows, results in batches:
        k = kind + '/' + mode
        archive = kind == trial.a.ARCHIVE
        if archive:
            references = ref.reference(raw[int(name)])
            labels = [r[3] for r in references]
        else:
            labels = [0] * len(rows)
        faults[k].update(summarize(rows, results))
        diff[k].update(changes(labels, results['lost'], results['boundary']))
        for variant, values in results.items():
            group = k + '/' + variant
            stats[group].update(counts(labels, values))
            if archive:
                pairs[group].update(pair_counts(references, values))
                stats[group + '/run' + name].update(counts(labels, values))
                for q in range(6):
                    part = [v for j, v in zip(labels, values) if j == q]
                    stats[group + '/q' + str(q)].update(counts([q]*len(part), part))
    original = read('score149')['groups']
    check(stats['archive/clean/lost'] == original['archive/clean/late'])
    check(stats['public/clean/intact'] == original['public/clean/split'])
    criteria = {k: (not any(v[field] for field in ('boundary_issued', 'intact_changed',
                                                   'lost_history_changed', 'neighbour_changed'))
                    and stats[k+'/boundary']['right'] > stats[k+'/lost']['right'])
                for k, v in faults.items()}
    return dict(pinned=PIN, groups=stats, pairs=pairs, faults=faults, changes=diff, criteria=criteria)


if __name__ == '__main__':
    save('score149b', score(Path(sys.argv[1]), Path(sys.argv[2])), sys.argv[3:])
