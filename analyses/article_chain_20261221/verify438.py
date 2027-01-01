"""Cross-check 438 aggregates against the seal and the 437B/424B population."""
from pathlib import Path
import json

HERE = Path(__file__).resolve().parent


def read(name):
    return json.loads((HERE/name).read_bytes())


def check(ok,why):
    if not ok:
        raise ValueError(why)


def main():
    report = read('results438.json')
    seal = read('seal438.json')
    old = read('results437b.json')['phases']
    sample = read('results424b.json')['calls']['early']
    audit = seal['audit']
    n = seal['pairs']
    check(seal==report['seal'] and seal['blocks']==276 and 2*n==sample['all']['n']==11876,'population')
    check(seal['seed']==438 and len(seal['observations'])==64,'seal')
    check(set(report['results'])=={'full','loss4'},'modes')
    check(8==len(set(report['origins'])) and report['percentiles']==[5,50,95,99],'clocks')
    check(audit['cancelled']==8*(n//16),'cancellations')
    check(audit['outputs']==audit['copy']==audit['source']==32*n,'per route')
    check(audit['replay_refused']==seal['commands']==64*n+audit['cancelled'],'retries')
    check(0<=audit['discarded_before_change']<=audit['discarded'],'early discard')
    cases = ('same','owner','path','both','return')
    for mode,s in report['results'].items():
        paths = s['paths']
        a = paths['all']
        check(a['n']==a['ack_correct']==8*n and a['source']==a['copy']==4*n,'destinations')
        check(0<=a['first_exact']<=a['first_source']-a['first_excluded']<=4*n,'original')
        check(a['first_source']==4*n and a['version_correct']==4*n,'balance')
        check(a['first_correct']==8*n-paths['path']['n']-paths['both']['n'],'early path')
        check(a['invalidated']==8*n-paths['same']['n'],'revocations')
        check(a['preview_valid_time']<=min(a['preview_time'],paths['same']['n']),'early valid')
        check(8*a['invalidated']+audit['cancelled']==4*audit['discarded']==audit['refused'],'refusals')
        check(a['a_first']+a['b_first']+a['tie']<=a['n'],'controls')
        for i,k in enumerate(cases):
            check(paths[k]['n']==8*((n+4-i)//5),k)
        for k in ('current_local','current_origin','stale_local','stale_origin'):
            row = paths[k]
            check(row['n']==2*n==row['ack_correct'],k)
            check(row['version_correct']==(2*n if k in ('current_local','stale_origin') else 0),k)
        for k in ('direct','preview'):
            unit = s[k]['calls']
            check(unit['all']['n']==s[k]['copy']['all']['n']==4*n,k)
            for q,row in old.items():
                v = unit['q'+q]
                check(v['n']==row['n']==2*sample['q'+q]['n'],q)
                if mode=='full':
                    check(all(row[f]==v[f] for f in ('correct','excluded','ambiguous')),q)
                check(all(s['direct']['calls']['q'+q][f]==v[f] for f in
                          ('n','correct','excluded','ambiguous')),q)
            for name,v in unit.items():
                check(v['n']==v['correct']+v['excluded']+v['ambiguous'],name)
                check(0<=v['room50']<=v['strict']<=v['local']<=v['correct'],name)
                check(v['strict']<=v['ceiling_hit']<=v['ceiling']<=v['ack_before_read'],name)
                check(v['strict']<=v['strict_path']<=v['local_path']<=v['before_read'],name)
                check(v['ack_before_read']+v['ack_tie']<=v['n'],name)
                check(v['early_valid']+v['stale_match']<=v['early_match'],name)
                check(all(v['strict_path']<=v['before_'+o] for o in report['origins']),name)
            for field,total in unit['all'].items():
                check(sum(unit['q'+q][field] for q in old)==total,field)
                check(sum(unit[case][field] for case in cases)==total,field)
            check(s[k]['pairs']['all']['n']==2*n,'source pairs')
            for name,p in s[k]['pairs'].items():
                check(p['room50']<=p['strict']<=p['ceiling_hit']<=p['ceiling']<=p['n'],name)
                check(p['strict']<=p['local']<=p['correct']<=p['n']-p['excluded'],name)
                check(2*p['n']==unit[name]['n'] and 2*p['strict']<=unit[name]['strict'],name)
            t = unit['all']
            print(mode,k,'strict',t['strict'],'instant bound',t['ceiling'],'of',t['n'])
        for name,p in s['paired'].items():
            check(p['win']+p['loss']+p['both']+p['neither']==p['n'],name)
            check(s['preview']['pairs'][name]['strict']==p['win']+p['both'],name)
            check(s['direct']['pairs'][name]['strict']==p['loss']+p['both'],name)
        for clocks in s['timing_ns'].values():
            check(all(sorted(v)==v and len(v)==4 for v in clocks.values()),'quantiles')


if __name__=='__main__':
    main()
