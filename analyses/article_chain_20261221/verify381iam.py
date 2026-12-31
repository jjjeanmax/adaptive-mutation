"""Audit IAM aggregate identities against session replay 375, no external data."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODES = ('full', 'loss', 'no_end', 'outage')
RULES = ('last_open', 'previous', 'repeated', 'agreement', 'fallback')


def check(ok, *info):
    if not ok:
        raise ValueError(info)


def read(name):
    return json.loads((HERE / (name + '.json')).read_bytes())


def verify():
    doc = read('results381iam')
    data = doc['groups']
    seal = read('seal381iam')
    prior = read('results375')
    check(doc['order'] == ['correct', 'wrong', 'unknown'] and doc['seal'] == seal)
    check(all(seal[k] == prior['seal'][k] for k in ('n', 'source', 'reference')))
    check(seal['n'] == data['all']['n'] + prior['crossings']['logins'] == 648041)
    check(data['all']['actors'] == 4949)
    check(data['multiple']['n'] == 10107 and data['unavailable']['n'] == 559957)
    partitions = {'all': [('early', 'late'), ('available', 'unavailable'),
                          ('exit', 'other'), tuple(t for t in data if t.startswith('source_'))],
                  'multiple': [('early_multiple', 'late_multiple')],
                  'unavailable': [tuple(t for t in data if t.startswith('miss_source_')),
                                  tuple(t for t in data if t.startswith('miss_')
                                        and not t.startswith('miss_source_'))]}
    methods = {v + '/' + m for v in MODES for m in RULES}
    for name, row in data.items():
        check(set(row) == methods | {'n', 'actors'} and 0 < row['actors'] <= row['n'])
        for key in methods:
            s = row[key]
            c = s['counts']
            check(len(c) == 3 and sum(c) == row['n'] and min(c) >= 0, name, key)
            check(0 <= s['persons_passing'] <= row['actors'])
            means = s['person_means']
            check(len(means) == 2 and min(means) >= 0 and sum(means) <= 1.00000002)
        for v in MODES:
            for narrow, broad in (('agreement','last_open'), ('agreement','previous'),
                                  ('repeated','previous'), ('last_open','fallback')):
                x, y = (row[v+'/'+m]['counts'] for m in (narrow, broad))
                check(x[0] <= y[0] and x[1] <= y[1] and x[2] >= y[2], name, v)
    for tag, parts in partitions.items():
        for group in parts:
            check(group and sum(data[p]['n'] for p in group) == data[tag]['n'], tag)
            for key in methods:
                check([sum(data[p][key]['counts'][j] for p in group) for j in range(3)]
                      == data[tag][key]['counts'], tag, group, key)
    for key, old in prior['by'].items():
        v, name = key.split('/')
        row = data[name]
        check((row['n'],row['actors']) == (old['n'],old['actors']))
        check(row[v+'/last_open']['counts'] ==
              [old.get('latest_open_'+k,0) for k in doc['order']], key)
    for tag in ('multiple', 'early_multiple', 'late_multiple'):
        check(data[tag]['full/last_open'] == data[tag]['full/fallback'])
    print('groups', len(data), 'baseline checks', len(prior['by']), 'methods', len(methods))
    for key in sorted(methods):
        ok = []
        for g in ('all','early','late','multiple','early_multiple','late_multiple'):
            c, w, u = data[g][key]['counts']
            if 5*c >= 4*(c+w+u) and 20*w <= c+w+u:
                ok.append(g)
        print(key, len(ok), *ok)


if __name__ == '__main__':
    verify()
