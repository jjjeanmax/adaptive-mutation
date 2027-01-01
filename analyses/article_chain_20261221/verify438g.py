"""Verify the frozen baseline, disjoint subtotals and refinement accounting."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = ('r04','r05','r06')
RULES = ('corroborated','single','cascade')
ARMS = ('agree',*RULES,'guard')


def read(file):
    return json.loads((HERE/file).read_bytes())


def check(ok, *where):
    if not ok:
        raise ValueError(where)


def verify_groups(table, original):
    check(set(table)==set(original)=={*SOURCES,'total'})
    for source, modes in table.items():
        check(set(modes)=={'full','loss'})
        for mode, tags in modes.items():
            previous = original[source][mode]
            check(set(tags)==set(previous))
            for tag, arms in tags.items():
                check(set(arms)==set(ARMS))
                for m in ('agree','guard'):
                    check(arms[m]==previous[tag][m],source,mode,tag,m)
                ref = arms['agree']
                for m, x in arms.items():
                    key = (source, mode, tag, m)
                    check(x['n']==ref['n'],key,'n')
                    if source=='total':
                        for field, t in x.items():
                            check(t==sum(table[s][mode].get(tag,{}).get(m,{}).get(field,0)
                                         for s in SOURCES),key,field)
                    if tag=='unbound' or m not in RULES:
                        continue
                    check(0<=x['strict']<=x['phase']<=x['available']-x['excluded']<=x['n'],key)
                    check(x['strict']==ref['strict']+x['gain'] and x['lost']==0,key,'gain')
                    check(x['wrong']==ref['wrong']+x['new_wrong'],key,'wrong')
                    check(x['excluded']==ref['excluded']+x['added'],key,'excluded')
                    check(x['joint_excluded']>=max(ref['joint_excluded'],x['wrong'],x['excluded']),
                          key,'joint')
                    if m=='single':
                        check(x['new_wrong']==0,key)
                    if tag in ('q0','routine','other_q0','actual_q0','same'):
                        check(x['added']==0,key,'q0')
                if tag!='unbound':
                    check(arms['cascade']['wrong']==arms['corroborated']['wrong'],tag)

def verify_bounds(ranges, data, missing):
    check(set(ranges)=={'full','loss'})
    for mode, entries in ranges.items():
        check(set(entries)==set(RULES))
        ref = data[mode]['all']['agree']
        for m, r in entries.items():
            x = data[mode]['all'][m]
            for metric, field in (('extra_hit','strict'),('new_wrong','wrong'),
                                  ('new_exclusion','excluded'),
                                  ('new_joint_exclusion','joint_excluded')):
                lo,hi = r[metric+'_min'],r[metric+'_max']
                observed = x[field]-ref[field]
                check(observed<=lo<=hi<=observed+missing,mode,m,metric,observed,lo,hi)
                first = 'extra_first' if metric=='extra_hit' else metric+'_first'
                check(0<=r[first+'_min']<=r[first+'_max']<=min(hi,3116),mode,m,first)
                check(r[first+'_min']<=lo,mode,m,first)
            if m=='single':
                check(r['new_wrong_max']==0,m)


def verify_cadence(cadence):
    old = read('results416.json')['cadence']
    check(set(cadence)=={'equal','observed'})
    for mode, tags in cadence.items():
        check(set(tags)==set(old[mode]),mode,'tags')
        for tag, arms in tags.items():
            check(set(arms)==set(ARMS))
            ref = arms['agree']
            for f in ('n','strict','wrong','excluded'):
                check(ref[f]==old[mode][tag]['agree'][f],mode,tag,f)
            for m in RULES:
                x = arms[m]
                check(x['n']==ref['n'] and ref['strict']<=x['strict']<=x['n'],mode,tag,m)
                check(x['wrong']>=ref['wrong'] and x['excluded']>=ref['excluded'],mode,tag,m)
                if not tag.startswith('diff'):
                    check(x['wrong']==ref['wrong']+x['new_wrong'],mode,tag,m)
                    check(x['excluded']==ref['excluded']+x['added'],mode,tag,m)
                if m=='single':
                    check(x['wrong']==ref['wrong'],mode,tag)


def main():
    report = read('results438g.json')
    old = read('results438b.json')
    seal = read('seal438g.json')
    check(report['seal']==seal and seal['blocks']==276)
    check(seal['original']==old['seal']['observations'])
    check(tuple(seal['arms'])==ARMS and tuple(seal['swapped'])==SOURCES)
    check(len(seal['observations'])==len(seal['timelines'])==64)
    check(report['unresolved']==old['unresolved'])
    verify_groups(report['groups'],old['groups'])
    verify_bounds(report['ranges'],report['groups']['total'],sum(report['unresolved'].values()))
    verify_cadence(report['cadence'])
    for mode, tags in report['groups']['total'].items():
        print(mode,[(m,tags['actual'][m]['strict'],tags['diff'][m]['strict'],
                     tags['all'][m]['wrong'],tags['all'][m]['joint_excluded']) for m in ARMS])


if __name__=='__main__':
    main()
