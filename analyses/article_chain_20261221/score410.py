"""Compare the sealed support projections with separately read findings."""
from collections import Counter
import csv
from pathlib import Path
import sys
import json

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from forecast410 import pin, forecasts, numbers, require, KNOWN, DAYS, rows

SEALED = '32c1c6ffca4d6bb7c38e2e042e90e05f98c3b41481b15e01b4c179c66c0b44d7'


def outcomes():
    with (HERE/'outcomes410.csv').open(encoding='utf8') as f:
        lines = list(csv.DictReader(f))
    require([x['id'] for x in lines] == numbers())
    codes = {'no_criticism': 1, 'criticism': 2, 'mixed': 3, 'indeterminate': 0}
    o = {x['id']: codes[x['disposition']] for x in lines}
    require(o[KNOWN] == 3)
    return o


def result(value, target):
    return 'uncertain' if value == 3 else 'correct' if value == target else 'wrong'


def cut(data, keys, truth):
    keys = list(keys)
    counts = {}
    for method in next(iter(data.values())):
        cells = Counter(result(data[k][method], truth[k]) for k in keys)
        counts[method] = {n: cells[n] for n in ('correct','wrong','uncertain')}
    return dict(n=len(keys), methods=counts)


def compare(records, o):
    answer = {}
    for val, group in [(1, 'no_criticism'), (2, 'criticism')]:
        ids = [k for k in records if o[k] == val]
        answer[group] = cut(records, ids, o)
        paired = Counter(result(records[k]['relation'], val) + '_' +
                         result(records[k]['task'], val) for k in ids)
        answer[group]['relation_to_task'] = paired
    return answer


def main():
    require(pin('forecasts410.json') == SEALED)
    sealed = json.loads((HERE/'forecasts410.json').read_bytes())
    require(sealed == forecasts())
    data = sealed['docket']
    y = outcomes()
    require(len(data) == 42 and set(data) == set(y)-{KNOWN})
    known_y = {when: 1 if i < 5 else 2 for i, when in enumerate(DAYS)}
    known = dict(zip(DAYS, sealed['seen'], strict=True))
    count_by_code = Counter(str(y[k]) for k in data)
    empty_id = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    available = {r['id'] for r in rows() if r['section_sha256'] != empty_id}
    alt = dict(y, **{'23dnu41': 0})
    kept = {k:v for k, v in data.items() if k in available}
    result_data = dict(sha256=SEALED, sources=pin('outcomes410.csv'),
        docket=count_by_code, available=len(available), all_homogeneous=compare(data,y),
        ambiguous_excluded=compare(data,alt), only_available=compare(kept,y),
        example={g:cut(known, [d for d in DAYS if known_y[d]==v], known_y)
                 for v,g in [(1,'no_criticism'), (2,'criticism')]})
    for name in ('no_criticism','criticism'):
        print(name, result_data['all_homogeneous'][name])
    path = HERE/'results410.json'
    if path.exists():
        require(json.loads(path.read_bytes()) == result_data)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(result_data, f, sort_keys=True, indent=1)
            f.write('\n')


if __name__ == '__main__':
    main()
