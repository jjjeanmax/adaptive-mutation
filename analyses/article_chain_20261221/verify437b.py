"""Aggregate reconciliation, including limits for identical pre-update inputs."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok,why):
    if not ok:
        raise ValueError(why)


def main():
    report = read('results437b.json')
    old = read('results424b.json')['calls']['early']
    seal = read('seal437b.json')
    c,ph,paths = report['clock'],report['phases'],report['by_path']
    units = 2*seal['pairs']
    check(seal==report['seal'] and seal['blocks']==276 and units==old['all']['n']==11876,'seal')
    check(c['jobs']==c['equal_route']==4*units and seal['jobs']==3*c['jobs'],'controls')
    check(c['copy_phase']==0 and c['final_in_time']<=c['ceiling']<=c['jobs'],'times')
    for key in ('control_a_first','control_b_first','equal_clocks'):
        check(0<=c[key]<=c['jobs'],key)
    check(sum(c[k] for k in ('control_a_first','control_b_first','equal_clocks'))<=c['jobs'],'order')
    cells = report['cells']
    for i in range(4):
        row = cells[str(i)]
        check(row['source']==units*(i in (1,2)) and row['swap']==units*(i in (1,3)),i)
        check(row['jobs']==units==row['source']+row['copy'],i)
        check(row['preview_exact_time']<=units-row['swap'],i)
    check(sum(row['strict_path'] for row in cells.values())==c['final_in_time'],'strict')
    for name,rows in paths.items():
        for label,counts in rows.items():
            n = counts['n']
            check(n==2*units==counts['exact']+counts['excluded']+counts['ambiguous'],name)
            if name in ('missing_source','missing_copy','uncertain'):
                check(counts['ambiguous']==n,name)
            if name=='final':
                check(counts['exact']==n,label)
            if name=='early':
                check(counts['exact']==counts['excluded']==units,label)
    check(paths['version_only']['source']['excluded']==sum(row['version_alias']
          for row in cells.values()),'version')
    for q,row in ph.items():
        check(row['n']==2*old['q'+q]['n']==row['correct']+row['excluded']+row['ambiguous'],q)
        check(row['strict']<=row['local']<=row['correct'] and row['strict']<=row['ceiling'],q)
    print('matched early pairs per outcome',2*units,'max hits per outcome',2*units//20)
    print('strict',sum(row['strict'] for row in ph.values()),'of',sum(row['n'] for row in ph.values()))
    s = read('results437.json')
    for mode,arms in s['results'].items():
        a = arms['direct']['calls']
        need = sum((4*a['q'+str(q)][0]+4)//5 for q in range(6))
        bound = a['all'][10]
        print(mode,'need',need,'instant correct bound',bound,'deficit',need-bound)
        for q in range(6):
            row = a['q'+str(q)]
            print(q,row[7],row[10],(4*row[0]+4)//5)
    prior = read('results436c.json')['timing_ns']
    for mode in ('full','loss4'):
        t = prior[mode+'/prepared']
        n = s['results'][mode]['direct']['calls']['all'][0]
        check(t['setup'][0]+t['start'][0]>t['control_start'][2],'quantiles')
        print(mode,'counterfactual cold start ceiling',2*((n*5-1)//100)+n-1-(n*95-1)//100)


if __name__=='__main__':
    main()
