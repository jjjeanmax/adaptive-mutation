"""Post hoc order strata for sealed r06 decisions. No fitting or new schedules.

The reference words describe evaluation subsets only. An unseen word from the
start of a run need not be new in the short window available to the estimator.
No inference about other organisations or independently labelled tasks follows.
"""
from bisect import bisect_right
from collections import Counter, defaultdict
from decimal import localcontext
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import score121 as s
from ownership108 import runs, ARCHIVES
from score121 import require

NAMES = ('ten', 'mix', 'paired')
SCOPES = ('train', 'train_validation', 'all_r05')
PROFILES = ('higher_legit', 'nominal', 'slower_agent')
STOP = 24_000_000_000
TRACES = {'single': '90963e47e1509a0c3fc537536cc381d6d03ae0d111a74c235dfd8c371d6e29b3',
          'bursts': 'b2377275124cd94a22ed279bab25339c8e10aad7cf388b60080478f56ff6f4c5'}


def sequence(ref):
    ts, qs = ref
    seq = tuple(q for t, q in zip(ts, qs, strict=True) if t < STOP)
    require(seq and all(x != y for x, y in zip(seq, seq[1:])), 'empty or duplicate phase')
    return seq


def text(word):
    return ''.join(map(str, word))


def vocabulary(sequences):
    """Include the initial q0 as a known single-character history."""
    prefixes, edges = Counter(), Counter()
    for seq in sequences:
        prefixes.update(seq[:i] for i in range(1, len(seq)+1))
        edges.update(zip(seq, seq[1:]))
    return prefixes, edges


def strata(word, bank):
    """A full prefix includes the phase being evaluated. History excludes it."""
    prefixes, edges = bank
    require(len(word) >= 2, 'need a transition')
    if word in prefixes:
        return ('seen',)
    stage = 'new_history' if word[:-1] not in prefixes else 'first_departure'
    edge = 'new_edge' if word[-2:] not in edges else 'seen_edge'
    return 'new_prefix', stage, edge


def training(folder):
    all_rows = runs(folder, 'r05')
    banks, edges = {}, {}
    splits = ('train', 'validation', 'test')
    families = []
    for part in splits:
        members = [r for r in all_rows if r['split'] == part]
        families.append({r['family'] for r in members})
        require(len(members) == 36 and len(families[-1]) == 18, 'r05 size')
        counts = vocabulary(sequence(s.z.stats.reference(r)) for r in members)[1]
        edges[part] = {text(k): v for k, v in counts.items()}
    require(len(set.union(*families)) == 54, 'family overlap')
    for i, scope in enumerate(SCOPES, 1):
        banks[scope] = vocabulary(sequence(s.z.stats.reference(r)) for r in all_rows
                                  if r['split'] in splits[:i])
    return banks, edges


def contexts(seq, banks):
    """Never use subsequent phases to determine whether a prefix is new."""
    for j in range(1, len(seq)):
        word = seq[:j+1]
        groups = ['all']
        for scope, bank in banks.items():
            groups += [scope+'/'+key for key in strata(word, bank)]
        if word[-2:] not in banks['train'][1]:
            groups.append('edge/'+text(word[-2:]))
        if word[-1] == 1 and word[-2:] in banks['train'][1]:
            groups.append('known_to_q1')
        yield j, word, groups


def outcomes(ref, calls):
    """Summarise the first fresh hit and all early application points separately."""
    ts, qs = ref
    seq = sequence(ref)
    delays = s.z.score.transitions(ref, calls)
    cells = [Counter() for q in seq]
    for j in range(1, len(seq)):
        lag = delays[j, seq[j]]
        cells[j]['timely' if s.z.score.hit(lag) else 'missing' if lag is None else 'late'] = 1
    use_counts = Counter()
    replies = [(cut, at, q) for cut, at, _, _, q in calls]
    for t, answer in zip(s.GRID, s.visible(replies, s.GRID), strict=True):
        j = bisect_right(ts, t)-1
        code = ('absent' if answer is None else 'uncertain' if answer[2] == 6 else
                'correct' if answer[2] == qs[j] else 'wrong')
        use_counts[code] += 1
        if j and t-ts[j] < s.DUE:
            cells[j]['early_'+code] += 1
            cells[j]['early_n'] += 1
    return cells, use_counts


def tally(groups, timing, archived, banks):
    require(timing == archived['extra_ns'], 'timer mismatch')
    use = {k: Counter() for k in NAMES}
    checks = {k: [Counter() for _ in range(6)] for k in NAMES}
    results = defaultdict(lambda: {name: Counter() for name in NAMES})
    counts = defaultdict(Counter)
    edges = defaultdict(Counter)
    coverage = defaultdict(lambda: defaultdict(set))
    keys = set()
    for row, answers, _, _ in groups:
        # The predictions are restored before the reference is joined.
        ref = s.z.stats.reference(row)
        seq = sequence(ref)
        profile = row['profile']
        require(profile in PROFILES and row['run_id'] not in keys, 'profile or stream')
        keys.add(row['run_id'])
        measured = {}
        for name in NAMES:
            measured[name], totals = outcomes(ref, answers[name])
            use[name].update(totals)
        for j, word, tags in contexts(seq, banks):
            for name in NAMES:
                checks[name][word[-1]].update(n=1, timely=measured[name][j]['timely'])
            for p in (profile, 'all'):
                edges[p][text(word[-2:])] += 1
                for tag in tags:
                    counts[p][tag] += 1
            for tag in tags:
                c = coverage[tag]
                for attr in ('run_id', 'family'):
                    c[attr].add(row[attr])
                c['prefixes'].add(word)
                c['histories'].add(word[:-1])
                c['edges'].add(word[-2:])
                categories = [tag]
                if tag in ('train/new_prefix', 'train/new_history', 'train/new_edge',
                           'all_r05/new_prefix', 'all_r05/new_edge', 'known_to_q1'):
                    categories.extend((tag+'/'+profile, tag+'/q'+str(word[-1])))
                for category in categories:
                    for name in NAMES:
                        cell = measured[name][j]
                        results[category][name].update(cell)
                        results[category][name].update(n=1)
                        if cell['timely'] != measured['ten'][j]['timely']:
                            results[category][name]['gain' if cell['timely'] else 'loss'] += 1
    require(len(keys) == 216 and counts['all']['all'] == 2594, 'cohort')
    for name in NAMES:
        require(use[name] == Counter(archived['results'][name]['grid']['total'])
                and checks[name] == archived['diagnostics'][name]['transitions'], '121 counts')
    for part in counts.values():
        for scope in SCOPES:
            prefix = scope+'/'
            n = part[prefix+'new_prefix']
            require(n + part[prefix+'seen'] == part['all']
                    and n == part[prefix+'new_history'] + part[prefix+'first_departure']
                    and n == part[prefix+'new_edge'] + part[prefix+'seen_edge'], 'order partition')
    for tag, by_name in results.items():
        for cell in by_name.values():
            require(cell['n'] == cell['timely']+cell['late']+cell['missing']
                    and cell['timely'] == by_name['ten']['timely']+cell['gain']-cell['loss']
                    and cell['early_n'] == sum(cell['early_'+k] for k in
                                                ('absent', 'uncertain', 'correct', 'wrong')),
                    'score coverage')
    sizes = {tag: {attr: len(v) for attr, v in items.items()} for tag, items in coverage.items()}
    return dict(by_profile=dict(counts), transitions=dict(edges), distinct=sizes), dict(results)


def score(folder):
    banks, edges = training(folder)
    archive = s.z.read('summary121')['modes']
    modes = {}
    cover = None
    for mode, seal in TRACES.items():
        require(seal == archive[mode]['trace'] == s.sha(s.HERE/(mode+'121_trace.json')), '121 seal')
        current, modes[mode] = tally(*s.restore(folder, mode), archive[mode], banks)
        require(cover is None or cover == current, 'order drift')
        cover = current
        print(mode, flush=True)
    return dict(retrospective=True, traces=TRACES, archives={k: v[1] for k, v in ARCHIVES.items()},
                r05_transitions=edges, r06=cover, outcomes=modes)


if __name__ == '__main__':
    root, *flags = sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec = 60
        result = score(Path(root))
    s.z.stats.write('order122_result', result, flags)
    print(result['r06']['by_profile']['all'])
