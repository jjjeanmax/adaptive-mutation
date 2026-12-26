"""Evaluate the frozen conditional questions against archived labels."""
from collections import Counter, defaultdict
from pathlib import Path
import base64
import sys
import zlib

import predict194b as p
from score194 import HERE, c, check, count, compare, digest, saved, save, unpack

SEAL = '943ce88939a25a233af406de1632804944b9a550fe887d6f2519f4090ad52624'


def report(root):
    check(digest(HERE/'sealed194b.json') == SEAL)
    sealed = c.read('sealed194b')
    check(sealed['pins'] == p.pins())
    prior = c.read('sealed194')['records']
    scores, pairs, changes, runs = [defaultdict(lambda:defaultdict(Counter)) for _ in range(4)]
    requests = defaultdict(Counter)
    gates = {}
    for i, tag, groups, tape, refs, matched, missing in saved.verified(root):
        if not tag.endswith('/256'):
            continue
        mode = tag.split('/')[0]
        record = sealed['records'].pop(f'{mode}/{i}')
        base = unpack(prior[f'{mode}/{i}'])
        full = unpack(prior[f'clean/{i}'])['refresh']
        good, bad, cases, sizes = (zlib.decompress(base64.b64decode(raw, validate=True))
                                  for raw in record['columns'])
        choices = dict(full=full, repeat=base['trusted'], absent=base['refresh'],
                       answer=good, inverted=bad)
        check(all(len(x)==len(refs) for x in (*choices.values(),cases,sizes)))
        for j, (row, gap) in enumerate(zip(refs,missing,strict=True)):
            check((0 < sizes[j]) == (cases[j] == 2) and (gap or not cases[j]))
            check((good[j] & full[j]) == full[j])
            check((good[j] | bad[j]) == choices['absent'][j])
            check(sizes[j] or good[j] == bad[j])
            q = row[3]
            truth = 1 << q
            if gap:
                requests[mode].update(missing=1, question=int(sizes[j]>0),
                    classes=cases[j], members=sizes[j])
                requests[mode][f'outcomes_{cases[j]}'] += 1
                requests[mode]['largest'] = max(requests[mode]['largest'],sizes[j])
            for name, mask in choices.items():
                key = mode+'/'+name
                val = mask[j]
                current = count(val, truth)
                for label in ('all', f'q{q}', 'transition' if row[5] else 'interior',
                              'queried' if sizes[j] else 'unqueried'):
                    scores[key][label].update(current)
                runs[key][str(i)].update(current)
                for ref in ('absent','repeat','full'):
                    changes[key][ref].update(compare(choices[ref][j],val,truth))
        for q,a,b in matched:
            for name, mask in choices.items():
                for label in ('all',f'q{q}','transition' if refs[a][5] or refs[b][5] else 'interior'):
                    pairs[mode+'/'+name][label].update(n=1,
                        both=int(mask[a]==1 and mask[b]==1<<q),
                        missed=int(not mask[a]&1 or not mask[b]&(1<<q)))
    check(not sealed['records'])
    for k, cell in scores.items():
        check(cell['all']['n']==6088 and pairs[k]['all']['n']==328)
    for mode in ('single','bursts'):
        key = mode+'/answer'
        gates[mode] = dict(
            phase=[v['n']>0 and 5*v['correct'] >= 4*v['n'] and 20*v['excluded']<=v['n']
                   for v in (scores[key][f'q{i}'] for i in range(6))],
            fewer=requests[mode]['question'] < requests[mode]['missing'],
            pairs=pairs[key]['all']['both']>=pairs[mode+'/repeat']['all']['both'],
            no_new_exclusions=not changes[key]['full']['newly_excluded'])
    return dict(seal=SEAL, scores=scores, pairs=pairs, delta=changes, requests=requests,
                runs=runs, gates_before_time=gates, timing=None, corporate_validation=None)


if __name__ == '__main__':
    save('score194b',report(Path(sys.argv[1])),sys.argv[2:])
