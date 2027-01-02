"""Cross-check 490C baseline reconstruction, phase totals and gate by archive."""
from collections import Counter
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCES = ('r04','r05','r06')


def check(test):
    if not test:
        raise ValueError('inconsistent restart aggregate')


def load(key):
    d,s = [json.loads((HERE/(prefix+key+'.json')).read_bytes())
           for prefix in ('results','seal')]
    check(d['seal']==s)
    return d


def total(table,pattern):
    return sum((Counter(table.get(pattern.format(src),{})) for src in SOURCES),Counter())


def verify(a,c,d):
    check(a['seal']['training']==c['seal']['training']==d['seal']['training'])
    report = []
    for plan in ('full','4/32','no_status'):
        alarm = total(d['alarms'],'{}/'+plan+'/whole')
        check(alarm['n']==202466 and alarm['lines']==506)
        if plan=='no_status':
            check(alarm==total(d['alarms'],'{}/full/whole'))
        report.append((plan,'internal',alarm['alerts'],alarm['any']))
        for src in SOURCES:
            left,right = [src+'/'+plan+'/'+name for name in ('profile','restart')]
            x,y = [doc['totals'][k+'/all'] for doc,k in ((a,left),(d['whole'],right))]
            check(x['n']==y['n'] and x['missing']==y['missing'])
            check(x['n']==d['alarms'][src+'/'+plan+'/whole']['n'])
            for k,doc in ((left,a),(right,d['whole'])):
                t=doc['totals']
                for labels in ([f'q{i}' for i in range(6)],['routine','preparation','incident']):
                    check(Counter(t[k+'/all'])==sum((Counter(t.get(k+'/'+q,{}))
                                                     for q in labels),Counter()))
            u,v = [doc['blocks'][k]['passed'] for doc,k in ((a,left),(d['whole'],right))]
            report.append((plan,src,x['h'],y['h'],x['e'],y['e'],u,v,
                           y['h']>=x['h'] and y['e']<=x['e'] and v>=u))
        for q in range(6):
            old,new = [total(doc['totals'],'{}/'+plan+'/'+name+'/q'+str(q))
                       for name,doc in (('profile',a),('restart',d['whole']))]
            check(old['n']==new['n'] and old['missing']==new['missing'])
            if q<3:
                report.append((plan,'q'+str(q),old['n'],old['h'],new['h'],old['e'],new['e']))
        if plan=='no_status':
            continue
        alarm = total(d['alarms'],'{}/'+plan+'/joined')
        check(alarm['n']==14720 and alarm['lines']==460)
        check(alarm['early']<=alarm['exact']<=alarm['any']<=alarm['lines'])
        report.append((plan,'joined',alarm['exact'],alarm['early'],alarm['other']))
        for name,doc in (('profile',c),('restart',d['prefix'])):
            for window,size in [('first8',3680),('rest',11040)]:
                p='{}/'+plan+'/'+name+'/'+window+'/'
                whole=total(doc['totals'],p+'paired')
                check(whole['n']==size and whole==total(doc['totals'],p+'agent')+
                      total(doc['totals'],p+'routine'))
                for col in ('h','e'):
                    check(whole['joined_'+col]==sum(total(doc['totals'],p+'q'+str(i))['joined_'+col]
                                                    for i in range(6)))
                report.append((plan,window,name,whole['joined_h'],whole['joined_e']))
    return report


if __name__ == '__main__':
    a,c,d = map(load,('489a','489c','490c'))
    for line in verify(a,c,d):
        print(*line)
    for row,key in ((d['whole']['totals']['r06/full/restart/q1'],'e'),
                    (d['prefix']['totals']['r05/4/32/restart/first8/paired'],'joined_h')):
        row[key]+=1
        try:
            verify(a,c,d)
        except ValueError:
            pass
        else:
            raise RuntimeError('missed corruption')
        row[key]-=1
