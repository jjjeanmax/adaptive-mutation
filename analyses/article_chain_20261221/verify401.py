"""Check stored aggregates independently, without a model, network or local archives."""
import itertools
import json
from pathlib import Path


def check(ok, *info):
    if not ok:
        raise ValueError(info)


def read(name):
    return json.loads((Path(__file__).parent / (name+'.json')).read_bytes())


def publication(a):
    s=a['results']
    check(a['seal']['cases']==329)
    for k,n in [('owner',10),('vendor_h',8),('vendor_z',23),('both',7),('union',34)]:
        v=s[k]
        check(v['n']==n==v['expected']==v['day'] and not v['missing'],k)
    for mode,c in s['union']['alerts'].items():
        for rule,x in c.items():
            check(x==sum(s[k]['alerts'][mode][rule] for k in ('owner','vendor_h','vendor_z'))
                  -s['both']['alerts'][mode][rule],mode,rule)
    t=a['pairs']
    for which in ('first','last'):
        for mode,mat in t[which]['matched'].items():
            for rule,(none,later,early,both) in mat.items():
                check(none+later+early+both==t[which]['n']==t['affected']['n']==7)
                check(t['affected']['alerts'][mode][rule]==early+both)
                check(t[which]['alerts'][mode][rule]==later+both)
        check(t[which]['matched']['full']['M']==t[which]['matched']['full']['D']==[1,0,4,2])
    check(s['union']['alerts']['full']['M']==31 and s['union']['alerts']['lag']['M']==17)


def phases(b):
    costs=b['seal']['cost']
    check(sum(v['blocks'] for v in b['counts'].values())==276)
    for name,d in b['main'].items():
        v=costs[name]
        check(v['n']==d['all/full']['n'] and v['bits']==2*v['hidden']-v['one'])
        for key,z in d.items():
            group,method=key.split('/')
            loss=d[group+'/loss']
            check(z['n']==loss['n'] and z['correct']+z['excluded']<=z['n'])
            check(z['correct']==loss['correct']-z['lost']+z['gained'])
            check(z['excluded']==loss['excluded']-z['rescued']+z['new_exclusions'])
            if method=='packed':
                check(z==d[group+'/full'] and not (z['differs_full'] or z['missed_full']))
            if group in ('all','transition'):
                prefix='q' if group=='all' else 'transition_q'
                for f,value in z.items():
                    check(value==sum(d.get(prefix+str(i)+'/'+method,{}).get(f,0)
                                      for i in range(6)),name,key,f)
            if group=='q0':
                for f,value in z.items():
                    check(value==d['routine/'+method][f]+d.get('preparation/'+method,{}).get(f,0))
        check(b['passes'][name]['packed']==b['counts'][name]['blocks'])
    check(len(b['offsets'])==32)
    for pos,row in enumerate(b['offsets']):
        check(row['full']==row['packed'] and row['full'][:2]==[33525,18])
        for method,(correct,excluded,lost,gained,rescued,new,missed,diff) in row.items():
            check(correct==row['loss'][0]+gained-lost and excluded==row['loss'][1]+new-rescued)
            if not pos:
                for i,f in enumerate(b['fields'].split()):
                    check(row[method][i]==sum(b['main'][n]['all/'+method][f] for n in ('r04','r05')))


def catalogue(c):
    g=c['groups']
    check(c['seal']['cases']==12288)
    for name,parts in [('group',((0,1),(2,3))),('cross',((0,2),(1,3)))]:
        values={}
        for bits in itertools.product((0,1),repeat=6):
            effects=[(bits[i//2],bits[i+2]) for i in range(4)]
            for left,right in (parts,parts[::-1]):
                for i in left:
                    for m,ix in [('pinned',left),('wrong',right),('base',range(4))]:
                        possibilities={effects[j] for j in ix}
                        t=values.setdefault(m,[0,0,0])
                        t[0]+=int(possibilities=={effects[i]})
                        t[1]+=int(effects[i] not in possibilities)
                        t[2]+=len(possibilities)
        for k,vals in values.items():
            z=g[name+'/'+k]
            check([z[f] for f in ('exact','excluded','width')]==[24*x for x in vals],name,k)
        check(g[name+'/base']==g[name+'/missing'])
        check(g[name+'/current/changed']==g[name+'/wrong/changed'])
        check(g[name+'/current/same']['excluded']==0)
        check(g[name+'/current']['excluded']*2==g[name+'/wrong']['excluded'])
        check(g[name+'/pairs']['conflict']*2+g[name+'/pinned']['exact']==6144)
        for method in ('ready','now'):
            prefix=name+'/'+method+'/'
            z=g[prefix+'strict']
            check(z['exact']==g[name+'/pinned']['exact'] and not z['excluded'])
            for k in ('own','elapsed','after','instant'):
                check(z['good']<=g[prefix+k]['good'] and z['timely']<=g[prefix+k]['timely'])
            for split in (('first','later'),('changed','same'),('control_first','control_last'),
                          ('effect0','effect1','effect2','effect3')):
                for field,value in z.items():
                    check(sum(g[prefix+k][field] for k in split)==value,prefix,field)


if __name__=='__main__':
    for letter,verify in zip('abc',(publication,phases,catalogue)):
        result=read('results401'+letter)
        seal=read('seal401'+letter)
        check(seal.get('summary',seal)==result['seal'])
        verify(result)
        print('401'+letter,'aggregates OK')
