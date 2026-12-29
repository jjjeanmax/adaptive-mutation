"""Count the actual observation opportunities, independently of any forecast."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from capture315 import fit, p, x, check


def windows(root, part, scores):
    records = defaultdict(Counter)
    changes = defaultdict(list)
    for r in p.rows(root, part):
        active = r['slots'].get('agent')
        edges = [x.v.clock(t['time_s']) for t in r['truth']]
        stop = r['stop']*x.UNIT
        calls = defaultdict(list)
        for t, slot, method, _, _, _, q, index, http, _ in r['calls']:
            if slot == active:
                check(q == r['truth'][index]['state'])
                calls[index].append((t*x.UNIT, http*x.UNIT))
        for i, t in enumerate(edges):
            if not i or t >= stop:
                continue
            bound = min(stop, edges[i+1]) if i+1 < len(edges) else stop
            key = str(r['truth'][i]['state'])
            row = records[key]
            row['n'] += 1
            due = t + x.DUE*x.UNIT
            row['short_window'] += bound < due
            if not calls[i]:
                row['no_call'] += 1
                continue
            s, h = min(calls[i])
            check(t <= h <= bound)
            if s <= t:
                row['early'] += 1
            elif s >= due:
                row['late'] += 1
            elif s >= min(h, bound):
                row['no_margin'] += 1
            else:
                row['possible'] += 1
            changes[key].append(s-t)
    for q, row in records.items():
        check(row['n'] == sum(row[k] for k in ('no_call','early','late','no_margin','possible')))
        for mode in x.MODES:
            obs = scores[part+'_'+mode]['onset']['us_direct/'+q]
            check(row['n'] == obs['n'] and row['n']-row['no_call'] == obs['identified'])
            check(row['possible'] >= obs['first']+obs['first_wrong'])
        gaps = sorted(changes[q])
        if gaps:
            row['first_call_wait_ns'] = [round(gaps[k] / x.UNIT)
                                         for k in (0,(len(gaps)-1)//2,-1)]
    return dict(records)


def main(root):
    def read(name):
        return json.loads((HERE/name).read_bytes())
    scores = read('score315.json')
    controls = read('controls315.json')['groups']
    swap = read('swap315.json')
    check(swap['routine']['total'] == swap['routine']['used'])
    for name in fit.ARMS:
        b = controls['routine315b/complete'][name]
        pair = swap['models'][name]['same']
        check(all(pair['routine'].get(k,0) == b.get(k,0)*swap['incidents']['used']
                  for k in ('n','ok','unknown','wrong')))
        check(pair['all']['correct']*swap['routine']['used'] ==
              pair['incident']['ok']*b['ok'])
        for test in ('routine315','routine315b'):
            r = controls[test+'/complete']
            check(all(r[name].get(k,0) == r[name+'_context'].get(k,0)
                      for k in ('n','ok','unknown','wrong')))
    files = ('audit315.py','score315.json','controls315.json','swap315.json',
             'pins315.json','clockscore315.json','source315.json')
    result = {part: windows(root, part, scores) for part in ('test','r06')}
    result['pins'] = {name:x.sha(HERE/name) for name in files}
    x.save(HERE/'audit315.json',result)


if __name__ == '__main__':
    main(Path(sys.argv[1]))
