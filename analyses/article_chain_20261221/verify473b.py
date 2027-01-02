"""Verify the frozen 473b summaries. No archive access, scheduling or replay.

The published counts permit checks by execution mode for retirement and by
source for phase estimates. They do not describe the overlap between the
two. A hypothetical hold on R does not establish a prevented delivery.
"""
from copy import deepcopy
from itertools import product
import os
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require
from verify470 import digest, size
from verify473 import total

REV = '8dcf1aa2b7d4d277f876cf151ebdeb2f2c29c97e'
MODES = 'normal nested cleanup worker mixed outside'.split()
POLICIES = 'parent group scope never'.split()
RULES = 'open control base reset instance both direct'.split()
FLAVOURS = RULES[2:6]
SOURCES = ('r04','r05')
VIEWS = ('visible','partial')
TAGS = dict(entry='012345',other='01234',intro='0',visible='01',partial='01')


def retirements(tab):
    require(set(tab)=={m+'/'+p for m,p in product(MODES,POLICIES)},'retirement cells')
    expected = dict(parent={'normal'},group=set(MODES[:3]),scope=set(MODES[:-1]),never=set())
    for mode in MODES:
        for pol in POLICIES:
            k = mode+'/'+pol
            result = 'missing' if pol=='never' else 'ok' if mode in expected[pol] else 'early'
            size(tab[k],'n '+result,k)
            require(tab[k]=={'n':96,result:96},k)
            n,h,e = numbers(tab[k],'n ok early')
            require((5*h>=4*n and 20*e<=n)==(mode in expected[pol]),k)
    for p,h in zip(POLICIES,(96,288,480,0),strict=True):
        x = total(tab[m+'/'+p] for m in MODES[:-1])
        require(numbers(x,'n ok early missing')==
                (480,h,0 if p=='never' else 480-h,480 if p=='never' else 0),p)
    require(tab['outside/scope']['early']==96,'unobserved worker')


def phases(tab):
    require(set(tab)=={f'{s}/{t}/{r}/{q}' for s,t,r in product(SOURCES,TAGS,RULES)
                       for q in TAGS[t]}, 'phase cells')
    # 24 blocks x 6 modes per source and old role. The old ordinary fragment
    # always has six calls. Each pair is reused with two different destinations.
    for i,src in enumerate(SOURCES):
        lengths = dict(entry=[144]*6,other=[[720,470,509,516,504],[720,512,535,524,456]][i],
                       intro=[2*288*(2+1)],visible=[576,576],partial=[576,576])
        for tag,r in product(TAGS,RULES):
            errors=[]
            for q,n in enumerate(lengths[tag]):
                k=f'{src}/{tag}/{r}/{q}'
                row=tab[k]
                size(row,'n h h250 e strict',k)
                h,t,e,strict = numbers(row,'h h250 e strict')
                require(row['n']==n and strict<=t==h and h+e==(0 if r in RULES[:2] else n),k)
                errors.append(e)
                if r=='both' or tag in ('entry','other') and r in FLAVOURS:
                    ref='reset' if r=='both' else 'base'
                    require(e==tab[f'{src}/{tag}/{ref}/{q}']['e'],k)
            if r in RULES[:2]:
                continue  # open/control return mask 63, not a phase
            if tag=='entry':
                expected=([[0,0,78,133,144,144],[0,0,144,144,144,144]]
                          if r=='direct' else [[0,144,46,5,0,0],[0,0,0,1,0,0]])
                require(errors==expected[i],(src,tag,r))
            if tag=='intro':
                expected=(576 if r=='direct' and not i or i and r in ('base','instance') else 0)
                require(errors==[expected],(src,tag,r))
            if tag=='partial':
                # With no new prefix the same input is scored against both
                # q0 and q1. A correct singleton on one excludes the other.
                e0=576 if i or r=='direct' else {'base':368,'instance':328}.get(r,0)
                require(errors==[e0,576-e0],(src,tag,r))
            if tag=='visible':
                require(errors==[0,144 if not i and r=='instance' else 0],(src,tag,r))
    for r,h,t in zip(RULES,[0,0,13214,13790,13070,13790,11611],
                     [0,0,27,22,28,20,13],strict=True):
        x=total(v for k,v in tab.items() if k.split('/')[2]==r)
        require(numbers(x,'n h h250 strict')==(15258,h,h,t),r)


def pair_checks(pairs,phase):
    require(set(pairs)=={f'{v}/{dest}/{r}' for v,dest,r in product(VIEWS,'ab',RULES)},'pair cells')
    for view,r in product(VIEWS,RULES):
        rows=[]
        for dest in 'ab':
            k=f'{view}/{dest}/{r}'
            x=pairs[k]
            size(x,'n h e strict',k)
            h=0 if view=='partial' or r in RULES[:2] else 432 if dest=='b' and r=='instance' else 576
            require(numbers(x,'n h e strict')==(576,h,0 if r in RULES[:2] else 576-h,0),k)
            rows.append(x)
        z=total(rows)
        a,b=[total(phase[f'{src}/{view}/{r}/{q}'] for src in SOURCES) for q in '01']
        require(z['n']==a['n']==b['n']==1152 and z['e']==a['e']+b['e'],(view,r))
        for field in ('h','strict'):
            require(a[field]+b[field]-z['n']<=z[field]<=min(a[field],b[field]),(view,r,field))
    # Conditional bound for the fixed, identical partial histories only.
    n=2*576
    allowed=n//20
    required=(4*n+4)//5
    require((2*allowed,2*required)==(114,1844) and 2*allowed<2*required,'partial bound')


def validate(d):
    seal=d['seal']
    require(seal['blocks']==2*24*6*2==576 and seal['modes']==MODES and
            seal['policies']==POLICIES and seal['rules']==RULES,'design')
    retirements(d['retire'])
    phases(d['phase'])
    pair_checks(d['pairs'],d['phase'])
    tab=d['readouts']
    require(set(tab)=={r+'/'+q for r,q in product(RULES+['suffix'],'05')},'readouts')
    for k,row in tab.items():
        r,q=k.split('/')
        size(row,'n hold',k)
        h=0 if q=='0' else 288 if r in FLAVOURS else 104 if r=='suffix' else 0
        require(numbers(row,'n hold')==(288,h),k)
        if q=='5' and r!='suffix':
            require(h==sum(d['phase'][f'{s}/entry/{r}/5']['h'] for s in SOURCES),k)


def main():
    os.environ['GIT_NO_LAZY_FETCH']='1'
    extras=('capture473.py','capture467.py','capture466d.py','results473.json',
            '@phase_route473.py','@phase_pending467b.py','@phase_handoff469.py',
            '@phase_source467c.py','@phase_scope467.py')
    d=source('473b',REV,'scope',extras)
    validate(d)
    edits=[('retire','nested/parent','early'),('retire','cleanup/group','ok'),
           ('retire','mixed/scope','ok'),('retire','worker/never','missing'),
           ('retire','outside/scope','early'),('phase','r04/entry/base/1','e'),
           ('phase','r05/intro/reset/0','h250'),('phase','r05/other/direct/1','strict'),
           ('phase','r04/partial/both/1','e'),('phase','r05/visible/control/0','h'),
           ('pairs','visible/b/instance','h'),('pairs','partial/a/direct','strict'),
           ('readouts','suffix/5','hold'),('readouts','both/0','hold')]
    for section,key,field in edits:
        other=deepcopy(d)
        other[section][key][field]+=1
        try:
            validate(other)
        except ValueError:
            continue
        raise ValueError(('accepted alteration',section,key,field))
    require(digest(d)=='1111c22e3be9c23f00364dd5aacf6dd354b7b69270d17cee6c296354a86e8dc8','473b totals')
    print('473b verified.',len(edits),'alterations rejected. Covered retirement 96/288/480 of 480.')
    print('Outside scope 96/96 early. Visible reset 1152/1152 pairs, partial 0/1152. Strict pairs 0.')
    print('Hypothetical q5 holds reset 288/288, suffix 104/288. No timing replay or protective outcomes.')


if __name__ == '__main__':
    main()
