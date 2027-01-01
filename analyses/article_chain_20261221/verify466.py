"""Cross-check the pinned 466 experiments without access to lab traces."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, numbers, require


Q=tuple('q'+str(i) for i in range(6))
LINES=('start','side')+Q


def clocks(d):
    rules=('open','blind','sender','power','simple','phase','short','fast','local')
    modes=('full','ten','three','four')
    require(d['seal']['blocks']==256 and tuple(d['seal']['modes'])==modes and
            tuple(d['seal']['rules'])==rules,'466 dimensions')
    require(len(d['by'])==324 and len(d['cost'])==36,'466 size')
    require(d['faults']==dict(cross=7506,old=128,repeat=7506,completed=7506),'rejection')
    def part(m,r,q):
        return d['by'][f'{m}/{r}/{q}']
    def total(m,r,labs=LINES):
        return sum((Counter(part(m,r,q)) for q in labs),Counter())
    for tag,a in d['by'].items():
        m,r,q=tag.split('/')
        same=part('full','open',q)
        require(numbers(a,'n w')==numbers(same,'n w'),tag)
        if q=='quiet':
            require(a==dict(w=64,n=64,missing=64,absent=64),tag)
            continue
        require(a['w']==(64 if q=='q0' else 128),tag)
        require(a['first_strict']<=a['first_pair']<=a['early']<=a['first']<=a['h'],tag)
        require(a['first_strict']<=a['strict']<=a['cumulative']<=a['pair']<=a['local']<=a['h'],tag)
        require(a['first']+a['excluded']+a['absent']==a['w'],tag)
        require(a['h']+a['e']+a['missing']==a['n'] and a['strict']<=a['possible'],tag)
        require(a['after_h']+a['after_e']<=a['after'] and a['after_e']<=a['e'],tag)
        require(a['twin_e']==a['e'] if q in ('q0','side','start') else a['h']<=a['twin_e']<=a['h']+a['e'],tag)
        require(not a['counter_error'] or r in ('blind','sender'),tag)
        if r=='local':
            require(numbers(a,'h e first excluded')==numbers(part('full','fast',q),
                                                            'h e first excluded'),tag)
        if r=='short':
            require(not a['vs_short'],tag)
        if r=='phase':
            require(not a['diff'],tag)
    expected=[(0,0,0,0,0,0,10,1530),(745,718,135,204,52,718,12,1300),
              (735,234,51,45,42,217,17,1463),(1510,359,119,104,71,323,16,996)]
    for m,ref in zip(modes,expected,strict=True):
        t={r:total(m,r) for r in rules}
        for r,v in t.items():
            z=d['cost'][f'{m}/{r}']
            require(z['n']==v['n']==7506 and v['w']==960 and z['late']==0,(m,r))
            require(0<z['max']<250_000_000 and 0<z['first_max']<250_000_000,(m,r))
        require((*numbers(t['phase'],'missing after'),*(t[r].get('after_e',0) for r in
                 ('blind','sender','phase')),t['sender'].get('counter_error',0),
                 *numbers(t['fast'],'diff strict'))==ref,m)
        print('466',m,'missing, after, E blind/sender/phase, sender errors, changes, strict',ref)
    require(numbers(total('full','fast',Q[1:]),'first first_strict w')==(361,84,640),'first')
    require(numbers(total('full','short',Q[1:]),'first first_strict w')==(95,21,640),'simple')
    require(numbers(total('full','fast'),'h e pair strict')==(7026,480,6961,1530),'full')
    require(numbers(part('full','fast','q1'),'first excluded first_strict')==(13,115,2),'q1')

def renewal(d,c):
    old=load('results465.json')['by']
    lag=load('results465c.json')['by']
    seed=load('seal466b.json')
    require(seed['blocks']==c['seal']['blocks']==2320 and c['seal']['changes']==256 and
            seed['observations']==c['seal']['previous'],'pins')
    require(len(c['by'])==220 and len(c['original_shift'])==40 and len(c['paired'])==30,'cells')
    for s in range(30):
        require(all(((i+s+27)%30>=27)==((i+s)%30<3) for i in range(30)),s)
    for k,v in c['by'].items():
        g,m,r,q=k.split('/')
        same=c['by'][f'{g}/{m}/intact/{q}']
        require(numbers(v,'n w missing')==numbers(same,'n w missing'),k)
        require(v['first']+v['excluded']<=v['w'] and v['h']+v['e']+v['missing']<=v['n'],k)
        require(v['twin_e']==v['e'] if q in ('q0','side','start') else v['twin_e']>=v['h'],k)
        if r=='set':
            a=c['by'][f'{g}/{m}/mix/{q}']
            require(all(v[name]<=a[name] for name in ('h','e','first','excluded','twin_e')),k)
        else:
            require(v['mistakes']<=v['e'] and v['mistakes']<=v['certain']<=v['n']-v['missing'],k)
            require(v['brier_1e6']<=2_000_000*(v['n']-v['missing']),k)
        if r!='intact' or g=='new':
            continue
        if g=='known':
            ref=d['by'][f'{m}/phase/{q}']
        else:
            ref=old[f'archive/full/balance/{q}'] if m=='full' else lag[f'archive/three/phase/{q}']
        fields='n w h e first excluded twin_e'
        require(numbers(v,fields)==numbers(ref,fields),k)
    for k,v in c['paired'].items():
        g,m,r=k.split('/')
        def total(r):
            return sum((Counter(c['by'][f'{g}/{m}/{r}/{q}'])
                        for q in (Q if g=='archive' else LINES)),Counter())
        baseline=total('intact')
        x=total(r)
        require(v['n']==(648 if g=='archive' else 256),k)
        require(v['gain']+v['lost']<=v['n'] and v['fixed']+v['extra']<=v['n'],k)
        require((v['dh'],v['de'])==(x['h']-baseline['h'],x['e']-baseline['e']),k)
        if r=='mix':
            print(k,numbers(x,'n h e first excluded certain mistakes'))
    for tag,a in c['original_shift'].items():
        t=c['by'][tag]
        require(tag.startswith('known/three/') and numbers(a,'n w')==numbers(t,'n w'),tag)


def load(name):
    return json.loads((HERE/name).read_text(encoding='utf8'))


def inline(d,r):
    require(r['seal']['blocks']==160 and len(r['by'])==126 and len(r['blocks'])==8,'service')
    def key(g,rule,q):
        return r['by'][f'{g}/{rule}/{q}']
    def sumrow(g,rule,labs=LINES):
        return sum((Counter(key(g,rule,q)) for q in labs),Counter())
    for tag,a in r['by'].items():
        g,rule,q=tag.split('/')
        n=64 if g=='known' else 96
        require(a['w']==(n if q in ('q0','quiet') else 2*n),tag)
        if q=='quiet':
            require(a==dict(n=n,w=n),tag)
            continue
        require(a['first']+a['excluded']<=a['w'] and a['h']+a['e']<=a['n'],tag)
        require(a['first_strict']<=a['strict']<=a['single']<=a['local']<=a['h'],tag)
        require(a['first_strict']<=a['first'] and a['strict']<=a['pair']<=a['local'],tag)
        require(a['strict']<=a['possible']<=a['n'],tag)
        fields='n w h e first excluded twin_e'
        if rule in ('base','blended'):
            alt=key(g,'fast' if rule=='base' else 'observer',q)
            require(numbers(a,fields)==numbers(alt,fields),tag)
        if g=='known' and rule in ('base','simple'):
            alt=d['by']['full/'+('fast' if rule=='base' else 'short')+'/'+q]
            require(numbers(a,fields)==numbers(alt,fields),tag)
    for tag,z in r['cost'].items():
        g,rule=tag.split('/')
        require(z['n']==sumrow(g,rule)['n'] and z['late']==0,tag)
        require(0<z['issue']<=z['work'] and 0<z['max']<250_000_000,tag)
    for tag,z in r['blocks'].items():
        g,a,b=tag.split('/')
        require(z['n']==(64 if g=='known' else 96) and z['gain']+z['lost']<=z['n'],tag)
        require(z['dh']==sumrow(g,a)['strict']-sumrow(g,b)['strict'],tag)
    for rule,expected in [('base',(10510,742,630,518,5)),
                          ('simple',(8288,2964,928,150,15)),
                          ('blended',(11008,244,795,887,36))]:
        a=sumrow('fresh',rule)
        b=sumrow('fresh',rule,Q[1:])
        require((a['h'],a['e'],a['strict'],b['first'],b['first_strict'])==expected,rule)
        require(b['w']==960 and a['n']==11252,rule)
        print('466d',rule,'H E strict q1-q5 first/strict',expected)
    require(numbers(key('fresh','blended','q5'),'n h twin_e')==(901,900,900),'twins')
    require(numbers(key('fresh','blended','q1'),'first excluded')==(133,59),'q1')


def main():
    d=source('466','2004afd81757721b567017581a7f58c8826ed0e6','admission',('external466.py','EXTERNAL466.md'))
    clocks(d)
    from external466 import calculate
    require(calculate()['commerce']['reported_transfer_to_notification']['open_hours']==[24,72],'dates')
    original=load('seal466b.json')
    from verify_memory457 import git, FOLDER, LAB, read
    seal='c8bd9c3f9b3d03704fe73543cbda7f9aa0d09c1c'
    require(json.loads(git('show',seal+':'+FOLDER+'seal466b.json'))==original,'466b pin')
    require(git('rev-parse',seal+'^').decode().strip()==original['program'],'466b parent')
    for name in ('PLAN466B.md','capture466b.py','results466.json','@phase_renewal466b.py',
                 '@tests/test_phase_renewal466b.py'):
        path=LAB+name[1:] if name.startswith('@') else FOLDER+name
        require(git('show',original['program']+':'+path)==read(path).encode(),path)
    c=source('466c','d80238e8967609fe44bd5690d94d6e61872c8310',None,('seal466b.json',))
    renewal(d,c)
    r=source('466d','3747073f299503bcf7f1234527464f9bc90ec40f','inline',('results466c.json',))
    inline(d,r)
    print('466-466d checks passed')


if __name__=='__main__':
    main()
