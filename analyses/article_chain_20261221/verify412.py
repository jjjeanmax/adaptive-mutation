"""Cross-check published counts offline, or rederive everything with --source."""
from collections import Counter
import json
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))


def read(name):
    return json.loads((HERE/(name+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent tables')


def compare():
    a,b,c,d,e=[read('results412'+s) for s in ('','b','c','d','e')]
    earlier=read('seal412')
    check(a['lag95_ms']==earlier['lag95_ms']==90)
    check(read('seal412b')['pairs']==earlier['pairs']['new']==a['coverage']['new']['pairs'])
    sample=a['coverage']['new']['timed']
    check(sample+b['skipped']['unmeasured']==2949 and sample==2739)
    check(sum(b['changes'].values())==sample)
    check(a['published']['overlap_measured']==b['raw']['n']==181)
    check(b['raw']['both']+b['raw']['reverse']==a['published']['overlap_early']==172)
    check(b['raw']['early']+a['published']['overlap_early']==181)
    for key,panel in a['groups'].items():
        for arm,truth in panel.items():
            for side,row in truth.items():
                check(row['n']==row['correct']+row['unknown']+row['excluded'])
                check(row['strict_app']<=row['strict']<=row['correct'])
                check(row['strict_app']<=row['app_room']<=row['room']<=row['n'])
                if key.startswith('last/'):
                    check(Counter(row)==Counter(a['groups'][key.replace('last','new')][arm][side])
                          +Counter(a['groups'][key.replace('last','seen')][arm][side]))
    for tag,panel in b['nominal'].items():
        mode,arm=tag.split('/')[0],tag.split('/')[-1]
        for y,z in panel.items():
            check(z['yes']+z['no']+z['unknown']==z['n'])
        if tag.count('/')!=1:
            continue
        check(sum(z['n'] for z in panel.values())==sample)
        if arm in ('early','dispatch','forced'):
            p=e['decisions']['all/'+tag]
            for state,counts in panel.items():
                lab='waiting' if state=='pending' else state
                for index,key in enumerate(('no','yes','unknown'),1):
                    check(p.get(lab+'/'+str(index),0)==counts[key])
    for key,shifts in b['shifts'].items():
        check(len(shifts)==32)
        for row in shifts:
            check(len(row)==12 and sum(row[::4])==sample)
            check(all(row[j]==sum(row[j+1:j+4]) for j in (0,4,8)))
    check(c['band']==[517,590] and d['band']==[0,590])
    for source in (c,d):
        for name,p in source['counts'].items():
            group=name.split('/')[0]
            if group in ('worker','other'):
                continue
            check(sum(p.values())==a['coverage']['training' if group=='train' else group]['timed'])
    check(Counter(d['counts']['worker'])+Counter(d['counts']['other'])==d['counts']['new'])
    check(e['sub']['all']==d['counts']['new'])
    check(Counter(e['sub']['native'])+Counter(e['sub']['script'])==e['sub']['both'])
    check(Counter(e['sub']['both'])+Counter(e['sub']['other'])==e['sub']['all'])
    check(sum(c['latest'].values())==sample)
    check({('running' if k=='live' else k):n for k,n in e['silent']['all'].items()}
          ==d['silent']['no_event'])
    for k in ('no_event','no_hook'):
        z=d['bounds'][k]
        check(z['inactive']>2716//20 and z['upper']==23-z['live'])
    for k,shifts in d['shifts'].items():
        check(len(shifts)==32)
        passed=0
        for row in shifts:
            check([p[0] for p in row]==[261,884,1594])
            check(all(0<=h<=n-u<=n for n,h,u in row))
            passed+=int(all(5*h>=4*n and 20*(n-h-u)<=n for n,h,u in row))
        check(passed==(17 if k.endswith('detected') else 0))
    for k,table in read('external412').items():
        check(sum(table['labels'].values())==table['n'])
        check(sum(table['labels_matched'].values())==table['matched'])
        check(table['agreement']['n']==30 and not table['agreement']['shared'])
    print('verified 412 through 412e,',sample,'pairs,',len(b['nominal']),'tables')


def source():
    import forecast412 as f
    import forecast412b as u
    import score412 as a, score412b as b, score412c as c, score412d as d, score412e as e
    import external412 as outside
    records=f.rows(0)
    check(f.forecast(records)==read('seal412') and u.seal(records)==read('seal412b'))
    check(a.evaluate(records,f.rows(1))==read('results412'))
    check(b.evaluate(records)==read('results412b'))
    for tag,calc in [('c',c.audit),('d',d.evaluate),('e',e.audit)]:
        check(calc(records)==read('results412'+tag))
    samples=outside.tables()
    check({k:outside.compare(samples,k) for k in ('Approved','Reject')}==read('external412'))
    print('all pinned source calculations agree')


if __name__=='__main__':
    compare()
    if sys.argv[1:]==['--source']:
        source()
