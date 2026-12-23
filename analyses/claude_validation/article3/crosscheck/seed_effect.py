"""Does the starting value of the generator change the chosen action? (article 3)

Evidence kind: code reading and a computed model; no measurement. The audited
function choice.pick is called read-only; no stand is contacted.

For each of 7 kinds of history and each of 6 sets of phases (no phases, i.e. the
policy 'PI_obs', and the five single mechanisms for 'PI_phase') the function is
called with 2 000 starting values: 84 000 calls. The program counts in how many
of the 42 combinations more than one action occurs.

For comparison the same count is made for the two policies of pilot 1 that are
random by their code: 'Prule' (choice.pick) and 'random' (estimate.select).
The last part reads the recorded estimates of the four series (recount of old
journals) and counts the episodes whose policy and kind of history fall into a
combination where the action depends on the starting value.

Usage (from the article directory):
    python -B crosscheck/seed_effect.py            # about 10 s
    python -B crosscheck/seed_effect.py --write    # also writes crosscheck/seed_effect.json
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import inputs as I  # noqa: E402

sys.path.insert(0, str(HERE.parents[1]))          # analyses/claude_validation
from common import paths  # noqa: E402

SEEDS = range(2000)
PHASE_SETS = (None, ['q1'], ['q2'], ['q3'], ['q4'], ['q5'])
SERIES = {'pilot1': ('measured',), 'pilot2': ('contrast', 'observed'),
          'reservation': ('reservation', 'observed'), 'contrast26': ('contrast26', 'observed')}


def jl(path):
    return [json.loads(line) for line in Path(path).read_bytes().splitlines()]


def recorded_episodes(dependent, root=None):
    """Episodes of the series whose (policy, kind of history) is a combination that depends on the seed.

    dependent: set of (policy, facts) and of (policy, None) for a policy that is random for any history.
    Only the policies that read the seed by their code can appear: 'phase' / 'PI_phase', 'PI_obs',
    'Prule', 'random', and 'oracle', which calls the same function as 'PI_phase'; every other policy
    of the series takes no seed (code reading).
    """
    base = paths.CLOSED_LOOP if root is None else Path(root) / paths.CLOSED_LOOP.relative_to(paths.REPO_ROOT)
    out = {}
    for name, parts in SERIES.items():
        folder = base.joinpath(*parts)
        truth = jl(folder / 'truth.jsonl')[1:]
        large = name in ('reservation', 'contrast26')      # estimates are every second row of issued.jsonl
        frames = jl(folder / 'issued.jsonl')[0::2] if large else jl(folder / 'forecasts.jsonl')
        if len(frames) != len(truth):
            raise ValueError('estimates and allocation differ in length: ' + name)
        c = Counter()
        for ref, frame in zip(truth, frames):
            policy, facts = ref['policy'], frame['answer']['facts']
            c['episodes'] += 1
            if (policy, facts) in dependent or (policy, None) in dependent:
                c['action_depends_on_seed'] += 1
                c['action_depends_on_seed/' + policy] += 1
        out[name] = dict(sorted(c.items()))
    return out


def build(audited=None, seeds=SEEDS, root=None):
    a = audited or I.Audited()
    choice, estimate = a.choice, a.estimate
    calls = 0
    table = {}
    for facts in choice.FACTS:
        for phases in PHASE_SETS:
            policy = 'PI_obs' if phases is None else 'PI_phase'
            seen = Counter(choice.pick(policy, phases, facts, seed) for seed in seeds)
            calls += len(seeds)
            table['%s / %s' % (facts, 'no phases' if phases is None else phases[0])] = dict(sorted(seen.items()))
    random_by_code = {}
    for facts in choice.FACTS:
        seen = Counter(choice.pick('Prule', None, facts, seed) for seed in seeds)
        random_by_code['Prule / ' + facts] = dict(sorted(seen.items()))
    valid = dict(valid=True, phases=['q1'], facts='both')
    random_by_code['random'] = dict(sorted(Counter(estimate.select('random', valid, seed) for seed in seeds).items()))
    dependent = {('Prule', k[8:]) for k, v in random_by_code.items() if k.startswith('Prule / ') and len(v) > 1}
    if len(random_by_code['random']) > 1:
        dependent.add(('random', None))
    for key, seen in table.items():
        facts, label = key.split(' / ')
        if len(seen) > 1:
            dependent |= ({('PI_obs', facts)} if label == 'no phases'
                          else {('PI_phase', facts), ('phase', facts), ('oracle', facts)})
    return dict(
        evidence_kind='code reading and computed model; no measurement',
        seeds=len(seeds), kinds_of_history=len(choice.FACTS), sets_of_phases=len(PHASE_SETS),
        combinations=len(table), calls=calls,
        combinations_with_one_action=sum(len(v) == 1 for v in table.values()),
        combinations_with_several_actions=sum(len(v) > 1 for v in table.values()),
        actions=table,
        policies_random_by_code=dict(
            combinations=len(random_by_code),
            combinations_with_several_actions=sum(len(v) > 1 for v in random_by_code.values()),
            actions=random_by_code),
        recorded_episodes=dict(kind='recount of old journals (recorded policy and kind of history)',
                               series=recorded_episodes(dependent, root)))


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--write', action='store_true', help='write seed_effect.json next to this file')
    args = p.parse_args(argv)
    result = build()
    if args.write:
        with open(HERE / 'seed_effect.json', 'w', encoding='utf-8', newline='\n') as f:
            f.write(json.dumps(result, indent=1, sort_keys=True, ensure_ascii=False) + '\n')
    print('calls', result['calls'], 'combinations', result['combinations'],
          'with one action', result['combinations_with_one_action'],
          'with several', result['combinations_with_several_actions'])
    print('random by code', result['policies_random_by_code'])
    print('recorded episodes', result['recorded_episodes']['series'])
    return result


if __name__ == '__main__':
    main()
