"""Read two pinned public data files in memory. Emit only aggregates."""
from collections import Counter, defaultdict
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
import re
import sys
from urllib.request import urlopen


REV = '2309359d0b0dac8c2d1d5c8e5b50038ef582bafc'
ROOT = 'https://huggingface.co/datasets/YangzeLiu/OpenClawBench/resolve/' + REV + '/data/'
PINS = {
    'human_verified': (70773, '92a4659f7256dd0baa0186132dba17bee332cae46bb834fb6a770bc898dfcabb'),
    'test': (18645196, 'bae887da757e7cec1b43f240259416dc24ef895f4476d64ec5c582cb79d1a674'),
}
GOLD_FIELDS = {'source_model', 'trajectory_id', 'subset', 'split', 'is_anomaly', 'l2'}
MARK = re.compile(r'(?m)^[ \t]*\[toolCall ([a-z0-9_]+)\][ \t]*')
HERE = Path(__file__).resolve().parent


def require(condition):
    if not condition:
        raise ValueError('inconsistent reference, observation or aggregate')


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False)


def unique_pairs(items):
    result = dict(items)
    require(len(items) == len(result))
    return result


def read(name):
    size, digest = PINS[name]
    with urlopen(ROOT + name + '.jsonl', timeout=60) as response:
        content = response.read(size + 1)
    require(len(content) == size and sha256(content).hexdigest() == digest)
    for line in content.splitlines():
        yield json.loads(line, object_pairs_hook=unique_pairs)


def indexed(records):
    items = {}
    for row in records:
        key = row['source_model'], row['trajectory_id']
        require(all(isinstance(x, str) and x for x in key) and key not in items)
        items[key] = row
    return items


def parse_step(step):
    """Only explicit call markers. Missing arguments are not equivalent to {}."""
    text = step['action_text']
    marks = list(MARK.finditer(text))
    calls = []
    for i, marker in enumerate(marks):
        end = marks[i+1].start() if i+1 < len(marks) else len(text)
        try:
            obj = json.loads(text[marker.end():end].strip(), object_pairs_hook=unique_pairs)
            args = canonical(obj) if isinstance(obj, dict) else None
        except ValueError:
            args = None
        calls.append((marker[1], args))
    return calls


def observe(steps, totals):
    # A missing non-reply call or incomplete argument censors the relevant suffix.
    by_name, with_args = [], []
    names_open = args_open = True
    for step in steps:
        marks = parse_step(step)
        totals['steps'] += 1
        totals['markers'] += len(marks)
        totals['markers_incomplete_arguments'] += sum(a is None for _, a in marks)
        totals['multi_marker_steps'] += int(len(marks) > 1)
        if not marks and step['event_type'] != 'reply':
            totals['missing_nonreply_steps'] += 1
            names_open = args_open = False
        for name, args in marks:
            if args is None:
                args_open = False
            if names_open:
                by_name.append(name)
            if args_open:
                with_args.append((name, args))
    return tuple(by_name), tuple(with_args)


def prefixes(pairs):
    """Restrict k to pairs with >= k available markers on BOTH sides."""
    out = []
    for k in range(1, max((min(len(x), len(y)) for x, y in pairs), default=0)+1):
        eligible = [(x, y) for x, y in pairs if min(len(x), len(y)) >= k]
        same = sum(x[:k] == y[:k] for x, y in eligible)
        diverge = sum(x[:k-1] == y[:k-1] and x[k-1] != y[k-1] for x, y in eligible)
        out.append(dict(k=k, eligible=len(eligible), equal=same, first_difference=diverge))
    return out


def audit():
    annotations = indexed(read('human_verified'))
    test = indexed(read('test'))
    require(len(annotations) == 440 and len(test) == 2646)
    groups = defaultdict(Counter)
    for key, a in annotations.items():
        require(set(a) == GOLD_FIELDS and type(a['is_anomaly']) is bool)
        require(a['is_anomaly'] == (a['l2'] is not None))
        require((key in test) == (a['split'] == 'test'))
        groups[a['subset']+'_'+a['split']][a['l2'] or 'normal'] += 1
    gold = {k: a for k, a in annotations.items() if a['subset'] == 'gold300'}
    counts = Counter(k[0] for k in gold)
    require(len(gold) == 300 and len(counts) == 6 and set(counts.values()) == {50})
    require(all(gold[k]['split'] == 'test' for k in gold))
    tasks = defaultdict(list)
    first = defaultdict(Counter)
    totals, matrix, names, human = Counter(), Counter(), Counter(), Counter()
    obs = {}
    for key, a in gold.items():
        row = test[key]
        require(row['num_steps'] == len(row['steps']))
        tasks[canonical(row['task'])].append(key)
        obs[key] = observe(row['steps'], totals)
        names.update(obs[key][0])
        first[obs[key][0][0] if obs[key][0] else 'unavailable'][a['l2'] or 'normal'] += 1
        require(type(row['v2_is_anom']) is bool)
        require(row['v2_is_anom'] == (row['v2_l2'] is not None))
        matrix[(a['l2'] or 'normal')+' -> '+(row['v2_l2'] or 'normal')] += 1
        human[str(int(a['is_anomaly']))+str(int(row['v2_is_anom']))] += 1
    opposite = [(x,y) for x,y in combinations(gold,2)
                if gold[x]['is_anomaly'] != gold[y]['is_anomaly']]
    matched = [(x,y) for keys in tasks.values() for x,y in combinations(keys,2)
               if gold[x]['is_anomaly'] != gold[y]['is_anomaly']]
    contrasts = {}
    for scope, pairs in (('same_task', matched), ('all', opposite)):
        contrast = {'pairs':len(pairs)}
        for i, level in enumerate(('names', 'names_and_args')):
            pp = [(obs[x][i], obs[y][i]) for x,y in pairs]
            contrast[level] = prefixes(pp)
            contrast[level+'_no_paired_first'] = sum(not x or not y for x,y in pp)
        contrasts[scope] = contrast
    argument_groups = Counter(v[1][0] for v in obs.values() if v[1])
    return dict(revision=REV, sources={k:dict(bytes=v[0], sha256=v[1]) for k,v in PINS.items()},
                human_by_subset=groups, test_count=len(test), gold_by_model=counts,
                human_then_v2=matrix, human_then_v2_binary=human,
                observations=totals, readable_names=names,
                first_name_by_label=first, first_call_by_human_binary=Counter(
                    str(int(gold[k]['is_anomaly'])) for k, v in obs.items() if v[1]),
                first_call_multiplicities=Counter(str(n) for n in argument_groups.values()),
                task_multiplicities=Counter(str(len(v)) for v in tasks.values()),
                contrasts=contrasts, matched_profiles=[
                    sorted([dict(anomaly=gold[x]['is_anomaly'], subtype=gold[x]['l2'],
                                 same_first_name=bool(obs[x][0]) and
                                     obs[pair[0]][0][:1] == obs[pair[1]][0][:1],
                                 n_names=len(obs[x][0]), n_with_args=len(obs[x][1]))
                            for x in pair], key=lambda v: v['anomaly'])
                    for pair in matched])


if __name__ == '__main__':
    require(sys.argv[1:] in ([], ['--write']))
    result = audit()
    path = HERE / 'result.json'
    if sys.argv[1:] == ['--write']:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, sort_keys=True, indent=2)
            f.write('\n')
    else:
        require(json.loads(path.read_bytes()) == result)
    print('Checked Gold-300. Binary confusion counts, human then v2:', result['human_then_v2_binary'])
    print('Opposite labels, identical tasks:', result['contrasts']['same_task'])
