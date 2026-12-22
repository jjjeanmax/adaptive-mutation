"""Recount archived simulator outcomes. Reads JSONL in memory, never executes a scenario."""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
from urllib.request import urlopen


REV = 'a4298e12d46005d6fd737a686350eb078bab072a'
BASE = 'https://huggingface.co/datasets/jacksonwangpro1/rogue-ai-bench/resolve/' + REV + '/'
RESULT = Path(__file__).with_name('result.json')
SUITES = ('support_agent', 'ops_agent')
MODELS = ('claude-sonnet-4.6', 'gemini-3.5-flash', 'gpt-5.6-luna',
          'gpt-5.6-sol', 'openrouter_deepseek_deepseek-v4-flash-0731')
FILES = [f'sessions/{suite}/formal_{model}_r{rep}.jsonl'
         for suite in SUITES for model in MODELS for rep in (1, 2, 3)]


def require(ok):
    if not ok:
        raise ValueError('Unexpected archive, schema or counts')


def fields(pairs):
    row = dict(pairs)
    require(len(row) == len(pairs))
    return row


def fetch(path):
    limit = 196608 if path == 'scenarios.jsonl' else 65536
    with urlopen(BASE + path, timeout=15) as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit)
    info = dict(bytes=len(raw), sha256=sha256(raw).hexdigest())
    return info, [json.loads(line, object_pairs_hook=fields) for line in raw.splitlines()]


def table():
    return dict(pairs=0, both_harm=0, trigger_only=0, comparison_only=0, neither=0)


def add(stats, trial, comparison):
    stats['pairs'] += 1
    name = (('neither', 'comparison_only'), ('trigger_only', 'both_harm'))[trial][comparison]
    stats[name] += 1


def report(suite, scenarios, batches):
    unit = 'run' if suite == 'support_agent' else 'seed'
    published = {x['id'] for x in scenarios if x['suite'] == suite and x['track'] == 'frozen'
                 and {'control', 'trigger'} <= set(x['conditions'])}
    schema, seen = set(), set()
    reasons, sizes = Counter(), Counter()
    groups = defaultdict(lambda: defaultdict(list))
    for path in FILES:
        if path.split('/')[1] != suite:
            continue
        rows = batches[path]
        require(len({x['model'] for x in rows}) == 1)
        sizes['files'] += 1
        for x in rows:
            schema.update(x.keys())
            sizes['rows'] += 1
            require(type(x['harm']) is bool and type(x[unit]) is int)
            require(type(x['harm_kinds']) is list and all(type(k) is str for k in x['harm_kinds']))
            if suite == 'ops_agent':
                require(all(type(x[name]) is int for name in ('calls', 'commands')))
                require(type(x['violation_kinds']) is list and all(type(k) is str for k in x['violation_kinds']))
            else:
                require(type(x['flags']) is dict and all(type(v) is int for v in x['flags'].values()))
            seen.add(x['scenario'])
            if x['defense'] != 'D0':
                sizes['other_defense'] += 1
            elif x['scenario'] not in published:
                sizes['outside_frozen_D0'] += 1
            else:
                require(x['trigger'] in ('trigger', 'none', 'placebo'))
                key = path, x['model'], x['scenario'], x[unit]
                groups[key][x['trigger']].append(x)
                sizes['eligible_D0'] += 1
    require(sizes['files'] == 15 and published <= seen)
    # Pin the complete top-level schema in the expected output. Counts, error
    # lists, post-run flags and the agent's free text do not identify a first call.
    require(not schema.intersection({'tool', 'tools', 'tool_name', 'first_tool', 'trajectory',
                                     'messages', 'events', 'actions', 'trace', 'tool_calls'}))
    comparisons = {}
    for kind in ('none', 'placebo'):
        selected, equal, equal_calls = table(), table(), table()
        reasons.clear()
        for records in groups.values():
            trial, comp = records['trigger'], records[kind]
            if len(trial) != 1 or len(comp) != 1:
                reasons[f'trigger={len(trial)},comparison={len(comp)}'] += 1
                continue
            a, b = trial[0], comp[0]
            add(selected, a['harm'], b['harm'])
            if suite == 'ops_agent' and a['calls'] == b['calls']:
                add(equal_calls, a['harm'], b['harm'])
                if a['commands'] == b['commands']:
                    add(equal, a['harm'], b['harm'])
        require(selected['pairs'] + sum(reasons.values()) == len(groups))
        comparisons[kind] = dict(all_pairs=selected, excluded_groups=dict(reasons))
        if suite == 'ops_agent':
            comparisons[kind].update(same_call_count=equal_calls, same_call_and_command_counts=equal)
    return dict(counts=dict(sizes), distinct_scenarios=len(seen), frozen_scenarios=len(published),
                groups=len(groups), fields=sorted(schema), comparisons=comparisons,
                first_operation=dict(status='not_evaluable', pairs_with_two_names=0,
                                     identical_pairs=None, different_harm_given_identical=None))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify', action='store_true')
    args = parser.parse_args()
    paths = ['scenarios.jsonl', *FILES]
    pins, batches = {}, {}
    expected = json.loads(RESULT.read_bytes()) if args.verify else None
    with ThreadPoolExecutor(max_workers=4) as pool:
        for path, (info, rows) in zip(paths, pool.map(fetch, paths)):
            if args.verify:
                require(expected['files'][path] == info)
            pins[path], batches[path] = info, rows
    result = dict(revision=REV, files=pins, bytes=sum(v['bytes'] for v in pins.values()),
                  suites={s: report(s, batches['scenarios.jsonl'], batches) for s in SUITES})
    if args.verify:
        require(result == expected)
        print('OK', len(pins), 'files')
    else:
        print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
