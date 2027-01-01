"""Aggregate audit independent of the inference runtime. No archived events required."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = ('r04','r05','r06')
ARMS = ('agree','phase_only','line_only','both','guard')
PHASES = range(6)
N = (809,1049,628,358,191,81)


def load(name):
    return json.loads((HERE/name).read_bytes())


def check(ok, *args):
    if not ok:
        raise ValueError(args)


def main():
    report = load('results438b.json')
    seal = load('seal438b.json')
    prior = load('results413b.json')['groups']
    check(seal==report['seal'] and seal['blocks']==276 and seal['count']==204786, 'seal')
    check(tuple(seal['arms'])==ARMS and tuple(seal['swapped'])==SOURCES, 'inputs')
    check(seal['training']['used']==dict(r04=13502,r05=24434,unresolved=362), 'train')
    check(len(seal['observations'])==len(seal['training']['rules'])==64, 'hashes')
    check(report['unresolved']==dict(r04=56,r05=314,r06=1950),'unlinked')
    groups = report['groups']
    for name in (*SOURCES,'total'):
        for mode in ('full','loss'):
            data = groups[name][mode]
            for tag,arms in data.items():
                check(set(arms)==set(ARMS),name,tag,'arms')
                if tag!='same':
                    old = prior[name][mode][tag]['agree']
                    for k,v in arms['agree'].items():
                        if k in ('gain','lost','new_wrong','added'):
                            continue  # The earlier comparison was against another baseline.
                        if k in old:
                            check(v==old[k],name,mode,tag,k,v,old[k])
                    if tag.startswith('actual'):
                        check(arms['agree']['available']==old['window'],tag,'window')
                for m,x in arms.items():
                    if name=='total':
                        for f,t in x.items():
                            check(t==sum(groups[s][mode].get(tag,{}).get(m,{}).get(f,0)
                                         for s in SOURCES),mode,m,tag,f)
                    check(x['n']==arms['agree']['n'],tag,'n')
                    if tag=='unbound':
                        continue
                    check(0<=x['strict']<=x['phase']<=x['available']-x['excluded']<=x['n'],tag,m)
                    check(0<=x['strict']<=min(x['ideal_line'],x['ideal_phase'],x['unique']),tag,m)
                    check(x['ideal_line']+x['ideal_phase']-x['available']<=x['strict'],tag,m)
                    if tag!='same' and not tag.startswith('diff'):
                        check(x['unique']==x['wrong']+x['ideal_phase'],tag,m)
                    check(x['strict']==arms['agree']['strict']+x['gain']-x['lost'],tag,m)
                    check(x['gain']<=x['changed_right']<=x['changed'],tag,m)
                    check(max(x['wrong'],x['excluded'])<=x['joint_excluded']<=x['n'],tag,m)
                    check(x['clean']<=x['strict']<=x['clean']+x['earlier'],tag,m)
                    if m in ('agree','phase_only'):
                        check(x['wrong']==arms['agree']['wrong'] and not x['new_wrong'],tag,m)
                    if m in ('line_only','guard'):
                        check(x['wrong']==arms['agree']['wrong']+x['new_wrong'],tag,m)
                        check(not x['lost'],tag,m)
                    if m=='guard' and tag in ('routine','other_q0','q0'):
                        check(not x['added'],tag,m)
                    check(arms['line_only']['wrong']==arms['both']['wrong'],tag,m)
    for mode,data in groups['total'].items():
        check(data['all']['agree']['n']==202466 and data['unbound']['agree']['n']==2320,mode)
        check(data['diff']['agree']['n']==40411 and data['same']['agree']['n']==884,mode)
        for tag,prefix,start in (('all','q',0),('actual','actual_q',0),('diff','diff_q',1)):
            for m,counts in data[tag].items():
                for field,total in counts.items():
                    check(total==sum(data[prefix+str(k)][m][field] for k in range(start,6)),tag,m,field)
        w = [data['actual_q'+str(i)]['agree'] for i in PHASES]
        check(tuple(x['n'] for x in w)==N and sum(x['available'] for x in w)==2299,mode)
        for tag,entry in report['ceilings'][mode].items():
            check(len(entry['subsets'])==31,tag)
            check([x+y for x,y in zip(entry['oriented'],entry['symmetric'],strict=True)]
                  ==[x['available'] for x in w],tag)
            for subset,(bound,restricted) in entry['subsets'].items():
                upper = sum(entry['oriented'][int(q)] for q in subset)
                check(0<=restricted<=bound<=upper,tag,subset)
                if tag=='plus_agree':
                    check(bound>=report['ceilings'][mode]['recent']['subsets'][subset][0],tag)
                    for m in ARMS:
                        strict = sum(data['actual_q'+q][m]['strict'] for q in subset)
                        check(strict<=bound,tag,m,subset)
        print(mode, [(m,data['actual'][m]['strict'],data['diff'][m]['strict'],
                      data['all'][m]['new_wrong']) for m in ARMS])


if __name__ == '__main__':
    main()
