"""Cross-check 416 against independently saved totals. No private records needed."""
import sys
from pathlib import Path
from math import isclose

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify413 import load, check, verify_bounds, ARCHIVES, N


def verify():
    doc, seal = load('results416'), load('seal416')
    check(doc['summary']==seal['summary'] and seal['blocks']==306)
    check(doc['summary']['reference']==load('seal407b')['observations'])
    check(sum(doc['summary']['training'][n] for n in ('r04','r05'))==37936)
    groups, past = doc['groups'],load('results413b')['groups']
    for name,modes in groups.items():
        for mode,groupset in modes.items():
            for tag,arms in groupset.items():
                for a in ('joint','no0','clock','fixed','agree'):
                    check(arms[a]==past[name][mode][tag][a])
                for a,x in arms.items():
                    check(x['n']==arms['agree']['n'])
                    if name=='total':
                        for metric,num in x.items():
                            check(sum(groups[k][mode].get(tag,{}).get(a,{}).get(metric,0)
                                      for k in ARCHIVES)==num)
                    if tag=='unbound':
                        continue
                    check(0<=x['strict']<=x['phase']<=x['n']-x['excluded'])
                    check(x['strict']+x['wrong']<=x.get('window',x['n']))
                    check(x['strict']-arms['joint']['strict']==x['gain']-x['lost'])
                    if a in ('relative','order','both416','guard416','loose'):
                        # This family only deletes a side of an ownership tie.
                        for k in ('strict','wrong','unique','excluded'):
                            check(x[k]>=arms['agree'][k])
                if tag in ('routine','q0','other_q0'):
                    check(arms['guard416']['excluded']==arms['agree']['excluded'])
    for mode,data in groups['total'].items():
        for a in doc['summary']['arms']:
            for tag,n in [('all',202466),('routine',133181),('diff',40411),
                          ('unbound',2320),('actual',3116)]:
                check(data[tag][a]['n']==n)
            for tag,prefix,start in [('all','q',0),('actual','actual_q',0),
                                     ('diff','diff_q',1)]:
                for k,v in data[tag][a].items():
                    check(v==sum(data[prefix+str(i)][a][k] for i in range(start,6)))
            check(tuple(data['actual_q'+str(i)][a]['n'] for i in range(6))==N)
            check(data['actual'][a]['window']==2299)
    verify_bounds(doc['allocation_bounds'])
    control = load('diagnose413')['agreement_bounds']
    for name,intervals in doc['against_agree'].items():
        for k,v in intervals.items():
            if 'base_' in k:
                check(v==control[name][k.replace('base_','test_')])
            if 'test_' in k:
                check(v==doc['allocation_bounds'][name][k])
            if k.endswith('_min'):
                check(v<=intervals[k[:-3]+'max'])
            if name=='total':
                check(sum(doc['against_agree'][a][k] for a in ARCHIVES)==v)
    for mode,tags in doc['calibration']['total'].items():
        for tag,models in tags.items():
            for model,bins in models.items():
                check(sum(b[0] for b in bins)==(202466 if tag=='all' else 80822))
                for i,(n,score,yes,sq) in enumerate(bins):
                    check((i/10-1e-10)*n<=score<=((i+1)/10+1e-10)*n)
                    check(0<=yes<=n and 0<=sq<=n)
                    if n:
                        check(sq+1e-7>=(score-yes)**2/n)
                    for j,v in enumerate(bins[i]):
                        check(isclose(v,sum(doc['calibration'][d][mode][tag][model][i][j]
                                            for d in ARCHIVES)))
    obs, equal = (doc['cadence'][k] for k in ('observed','equal'))
    check(set(obs)==set(equal))
    for tag,arms in obs.items():
        for a,x in arms.items():
            check(x['n']==equal[tag][a]['n']==arms['agree']['n'])
            for record in (x,equal[tag][a]):
                check(record['strict']+max(record['wrong'],record['excluded'])<=record['n'])
    ext = load('external416')
    check(ext['first_creation_ms']-ext['first_display_ms']==ext['client']['different_ms'][0])
    check(sum(e['client_displayed_by_event'] and not e['client_created_by_event']
              for e in ext['milestones'])==2)
    print('416: archive controls, allocation bounds, calibration and cadence verified')


if __name__=='__main__':
    verify()
