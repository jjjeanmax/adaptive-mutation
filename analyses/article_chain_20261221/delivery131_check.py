"""Recompute both receiver tables and paired deadlines. No collector import."""
from collections import Counter, defaultdict
from functools import lru_cache
import gzip
from hashlib import sha256
from itertools import product, zip_longest
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
LIMIT = 250_000_000
KINDS = ('length', 'present', 'first_key', 'constant', 'contents')
ROUTES = ('one_ok', 'one_changed', 'both_ok', 'both_changed', 'tail_changed', 'head_changed')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def parse(line):
    def pairs(xs):
        obj = dict(xs)
        require(len(obj) == len(xs), 'duplicate JSON key')
        return obj
    require(line is not None, 'incomplete pair')
    return json.loads(line.decode('ascii'), object_pairs_hook=pairs)


def validate(item, names, integers=''):
    require(type(item) is dict and set(item) == set(names.split()), 'schema')
    require(all(type(item[x]) is int and item[x] >= 0 for x in integers.split()), 'types')


@lru_cache(maxsize=32)
def table(handler, final):
    # Independent formula from the predeclared SQL fixture. The remaining
    # 255 rows are all sent together, and read back in key order.
    content = []
    for i in (range(1, 256) if final else range(1)):
        k = 'K' + str(i).zfill(4)
        blob = ''.join(format((7 + 31*j + 17*i) % 251, '02x') for j in range(16))
        v = (('integer', 5), ('integer', 1), ('integer', int(i == 0)),
             ('text', 'from_a_to_b'), ('bytes', blob))[handler]
        content.append([k, *v])
    checksum = sha256(json.dumps(content, separators=(',', ':')).encode('ascii')).hexdigest()
    return content[0], content[-1], len(content), checksum


def route_name(n, owner, rep, route):
    other = (owner + 1 + rep % 2) % 3
    alternatives = ([owner], [other], [owner, owner], [other, other],
                    [owner, other], [other, owner])
    require(type(route) is list and all(type(x) is int for x in route)
            and route in alternatives and len(route) == (1 if n == 1 else 2), 'route')
    return ROUTES[alternatives.index(route)]


def verify_run(run, handler, route, refs):
    validate(run, 'ref measured start sent_first sent_all receipts', 'start sent_first sent_all')
    key = run['ref']
    require(type(key) is str and re.fullmatch('[a-f0-9]{24}', key) and key not in refs,
            'call key')
    refs.add(key)
    require(type(run['measured']) is bool and type(run['receipts']) is list,
            'control indicator')
    start = run['start']
    require(0 < start <= run['sent_first'] <= run['sent_all'], 'sender clock')
    for i, (row, receiver) in enumerate(zip(run['receipts'], route, strict=True)):
        validate(row, 'ref received committed first last count digest receiver',
                 'received committed count receiver')
        expected = table(handler, bool(i))
        require(row['ref'] == key and row['receiver'] == receiver, 'receiver binding')
        require((row['first'], row['last'], row['count'], row['digest']) == expected,
                'receiver stored unexpected result')
        require(start <= row['received'] <= row['committed'], 'receiver clock')
        if i:
            require(run['sent_first'] <= row['received'], 'tail before initial send')
            if receiver == route[0]:
                require(run['receipts'][0]['committed'] <= row['received'], 'channel order')


def evaluate(obs, pair, refs):
    validate(pair, 'owner handler n planned_route rep runs', 'owner handler n rep')
    h, owner, n, rep, route = (pair[k] for k in ('handler', 'owner', 'n', 'rep', 'planned_route'))
    require(h < 5 and owner < 3 and n in (1, 256) and rep < 20, 'cell')
    name = route_name(n, owner, rep, route)
    runs = pair['runs']
    require(type(runs) is list and len(runs) == 2, 'missing control')
    for run in runs:
        verify_run(run, h, route, refs)
    require(runs[0]['measured'] != runs[1]['measured'], 'order')
    require(max([runs[0]['sent_all']] + [r['committed'] for r in runs[0]['receipts']])
            <= runs[1]['start'], 'overlapping pair')
    run, control = sorted(runs, key=lambda x: not x['measured'])
    validate(obs, 'ref expected prepared ready replies', 'expected prepared ready')
    start = run['start']
    require(obs['ref'] == run['ref'] and obs['expected'] == owner
            and 0 < obs['prepared'] <= obs['ready'] <= start, 'late registration')
    require(type(obs['replies']) is list and len(obs['replies']) == len(route), 'reply count')
    indexed = {}
    last = start
    for reply in obs['replies']:
        validate(reply, 'ref channel sample effects match arrival seen issued delivered',
                 'channel arrival seen issued delivered')
        require(reply['ref'] == run['ref'] and last <= reply['seen']
                and start <= reply['arrival'] <= reply['seen'] <= reply['issued']
                <= reply['delivered'], 'decision clock')
        last = reply['delivered']
        if run is runs[0]:
            require(last <= control['start'], 'answer overlaps control')
        i = 0 if reply['sample'][0] == 'K0000' else 1
        require(i < len(route) and i not in indexed, 'unexpected part')
        fact = run['receipts'][i]
        require(reply['arrival'] == fact['received'] and reply['channel'] == fact['receiver']
                and reply['sample'] == fact['last'], 'evidence differs from archive')
        require(reply['match'] is (reply['channel'] == owner), 'match calculation')
        candidates = [kind for j, kind in enumerate(KINDS) if table(j, bool(i))[1] == reply['sample']]
        require(reply['effects'] == candidates, 'output interpretation')
        indexed[i] = reply
    first, final = indexed[0], indexed[len(route)-1]
    direct = first['delivered'] - start
    span = final['arrival'] - start
    other = control['receipts'][-1]['received'] - control['start']
    available = min(span, LIMIT)
    correct = first['match'] == (run['receipts'][0]['receiver'] == owner)
    left = set(first['effects'])
    both = left.intersection(final['effects'])
    wanted = KINDS[h]
    # The final part is the one containing the last ordered row, even if it
    # arrived first. Do not select a later deadline after observing the result.
    counts = dict(n=1, first_right=int(correct), last_right=int(
        final['match'] == (run['receipts'][-1]['receiver'] == owner)),
        first_matches=int(first['match']), last_matches=int(final['match']),
        wrong_carry=int(first['match'] != final['match']),
        wrong_expected_only=int(not final['match']),
        before_last=int(correct and direct < available),
        before_paired=int(correct and direct < min(available, other)),
        before_commit=int(correct and direct < min(LIMIT, run['receipts'][-1]['committed']-start)),
        tail_arrived_first=int(final['arrival'] < first['arrival']),
        tail_observed_first=int(final['seen'] < first['seen']),
        first_unique=int(left == {wanted}), both_unique=int(both == {wanted}),
        first_excluded=int(wanted not in left), both_excluded=int(wanted not in both))
    times = dict(first_answer_ns=direct, last_receipt_ns=span,
                 paired_receipt_ns=other, difference_ns=span-other)
    return (h, owner, rep, name), int(runs[0]['measured']), counts, times


def summarize(folder):
    files = [folder / (name + '.jsonl.gz') for name in ('seen', 'truth')]
    hashes = [sha256(f.read_bytes()).hexdigest() for f in files]
    refs, cells = set(), set()
    order = Counter()
    groups = defaultdict(Counter)
    samples = defaultdict(lambda: defaultdict(list))
    with gzip.open(files[0]) as views, gzip.open(files[1]) as facts:
        for x, y in zip_longest(views, facts):
            key, first, metrics, durations = evaluate(parse(x), parse(y), refs)
            require(key not in cells, 'duplicate cell')
            cells.add(key)
            h, owner, rep, name = key
            order[h, owner, rep % 2, name, first] += 1
            timing = 'measured_first' if first else 'control_first'
            size = 'one' if name.startswith('one') else 'many'
            for group in ('all', size, name, name + '/' + timing, size + '/' + timing,
                          size + '/' + KINDS[h]):
                groups[group].update(metrics)
                for k, value in durations.items():
                    samples[group][k].append(value)
    require(cells == set(product(range(5), range(3), range(20), ROUTES)), 'design incomplete')
    require(len(order) == 360 and set(order.values()) == {5}, 'order imbalance')
    for group, values in samples.items():
        for key, seq in values.items():
            seq.sort()
            groups[group][key + '_middle_pair'] = [seq[(len(seq)-1)//2], seq[len(seq)//2]]
    return dict(sha256=hashes, exercise_only=True, incident_labels=False,
                pairs=len(cells), runs=len(refs), groups=groups)


if __name__ == '__main__':
    require(sys.argv[2:] in ([], ['--write']), 'folder [--write]')
    result = summarize(Path(sys.argv[1]))
    report = HERE / 'delivery131_result.json'
    if sys.argv[2:]:
        with report.open('x', encoding='utf8') as file:
            json.dump(result, file, sort_keys=True, indent=2)
            file.write('\n')
    else:
        require(json.loads(report.read_bytes()) == result, 'report changed')
    print(result['groups']['all'])
