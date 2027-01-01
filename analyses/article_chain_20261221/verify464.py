"""Verify 464 from sealed source revisions and aggregate counts only."""
from collections import Counter, defaultdict
from fractions import Fraction
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require


def total(rows):
    a = Counter()
    for r in rows:
        a.update(r)
    return a


def external():
    # Offline transcription of Table 12. Compare exact ratios before rounding.
    from external464 import compute
    r = compute()
    a,b = Fraction(279057,286200),Fraction(7306,73800)
    require((r['normal'],r['malicious'],r['sessions'])==(286200,73800,360000),'Real test')
    require(r['min_false_negatives_to_reconsider']==7306-73800//20==3616,'FN budget')
    for field,v in [('accuracy',Fraction(279057+66494,360000)),('fnr',b),
                    ('normal_correct_upper_at_5pct_malicious_exclusion',a/(20*b)),
                    ('malicious_exclusion_lower_at_80pct_normal_correct',4*b/(5*a))]:
        require(r['percent'][field]==round(float(v*100),6),field)


def simultaneous(d):
    rows = d['by']
    cases = ('join','split','version','cancel','switch','hidden','missing','outage')
    blocks = ['block'+str(j) for j in range(8)]
    require(d['seal']['trials']==d['seal']['blocks']*2*11==16896,'issuances')
    for name in d['seal']['rules']:
        def row(g,q):
            return rows[f'{g}/{name}/q{q}']
        for q in (0,5):
            ref = row('all',q)
            for parts in (cases,blocks,('past0','past1'),['h'+str(j) for j in range(6)]):
                require(dict(total(row(g,q) for g in parts))==ref,(name,q,parts))
            for g in (*cases,'all'):
                r,t = row(g,q),row(g,5-q)
                require(r['h']==t['e'] and r['strict']<=r['within']<=r['h'],(g,name,q))
                require(r['exact']+r['withheld']==r['possible']==rows[f'{g}/open/q{q}']['exact'],g)
                require(r['withheld']==t['withheld']<=t['loss'] and r['loss']==t['loss'],g)
            require(numbers(ref,'n possible late')==(768,480,0),name)
    # Success among the attainable 480, routine loss and E among all 768.
    for name,expected in [('phase',(32,32,32,480,31)),('plain',(64,64,64,480,63)),
                          ('current',(192,192,192,384,186)),('safe',(384,384,192,384,189)),
                          ('novel',(96,96,96,480,94)),('deny',(480,672,0,0,0))]:
        good,bad = (rows[f'all/{name}/q{q}'] for q in (0,5))
        require((bad['withheld'],good['loss'],good['e'],bad['e'],bad['strict'])==expected,name)
    for q in (0,5):
        cmp = d['paired'][f'all/q{q}']
        require(total(d['paired'][f'{b}/q{q}'] for b in blocks)==cmp,q)
        require(numbers(cmp,'actions extra fewer saved new_loss')==(32,0,32,32,0),q)
        for key in ('phase','current','safe'):
            require(rows[f'hidden/{key}/q{q}']['withheld']==0,key)
    # Every stopped reconstruction necessarily suppresses a matched routine report.
    require(768//20==38 and 38<480*4//5,'paired loss budget')
    require(numbers(rows['selected/phase/q5'],'n withheld')==(48,16),'selected')
    print('464 phase 32/480, plain 64/480, current 192/480, safe 384/480')


def prerequisites(d):
    rebuilt = defaultdict(Counter)
    for key,v in d['detail'].items():
        src,order,mode,rule,size,q = key.split('/')
        require(v['n']==int(size)*v['w'] and v['h']+v['e']<=v['n'],key)
        if q!='q0':
            require(v['h']<=v['twin_e'] and v['first']<=v['twin_excluded'] and v['paired']==0,key)
        rebuilt['/'.join((order,mode,rule,q))].update(v)
    require(dict(rebuilt)==d['archive'] and d['seal']['blocks']==384,'regroup lengths')
    for m,direct,errors in [('full',94,331),('after',96,331),('before',92,324)]:
        def phase(r,q=5):
            return rebuilt[f'overlap/{m}/{r}/q{q}']
        def side(r):
            return total(d['other'][f'{s}/overlap/{m}/{r}'] for s in ('r04','r05'))
        require(tuple(phase(r)['clean'] for r in ('chain','supported','direct','votes','any_r'))
                ==(121,76,direct,1,184),m)
        require(numbers(phase('chain'),'w first twin_excluded twin_e n')==(192,118,118,errors,960),m)
        require(numbers(side('chain'),'e n any_e sessions')==(86,6528,32,192),m)
        for r in ('supported','direct','votes'):
            require(phase('chain',0)['e']<=phase(r,0)['e'] and side('chain')['e']<=side(r)['e'],r)
    print('464b overlap full: 121/192 clean, matched routine E 331/960, neighbour E 86/6528')


def forward(d,b):
    rows = d['by']
    require(d['seal']['blocks']==576 and len(d['cal'])==24,'runs')
    for item,v in rows.items():
        if not item.startswith('all/'):
            continue
        _,order,mode,name,label = item.split('/')
        require(v['h']+v['e']<=v['n'] and v['first']+v['excluded']<=v['w']==192,item)
        for parts in [('r04','r05')]+([('C2','C8')] if label in ('q4','q5') else []):
            require(dict(total(rows[s+item[3:]] for s in parts))==v,item)
        if mode=='full' and order!='odd' and name in ('chain','votes') and label.startswith('q'):
            origin = 'serial' if order=='serial' else 'overlap'
            old = b['archive'][f'{origin}/full/{name}/{label}']
            require(all(old[f]==n for f,n in v.items()),item)
    for run,size in d['size'].items():
        require(size['n']==192 and not size['overflow'],run)
        def row(name,label):
            return rows[f'all/{run}/{name}/{label}']
        for name in ('simple','symbol','kinds','forward'):
            v = d['cal'][run+'/'+name]
            merged = total(row(name,q) for q in ['start','side']+[f'q{i}' for i in range(6)])
            require(v['n']==merged['n']==13056 and v['wrong']<=merged['e'],(run,name))
            require(0<=v['wrong']<=v['high']<=v['n'] and 0<=v['brier']<=2000000*v['n'],run)
        for label in ('q4','q5'):
            r = row('forward',label)
            require(r['h']>max(row(n,label)['h'] for n in ('symbol','chain')),run)
            require(r['h']==r['twin_e'] and r['n']==960,run)
        require(row('forward','q4')['h']==960 and row('forward','q5')['excluded']>=96,run)
        for name in ('simple','kinds','symbol'):
            require(d['cal'][run+'/forward']['brier']<d['cal'][run+'/'+name]['brier'],run)
    for name,expected in [('forward',(3249551982,70078,661)),('symbol',(15816096420,59994,3306)),
                          ('simple',(18822952081,51602,3824)),('kinds',(5483263216,69575,888))]:
        # Six replays of the same families. Each Brier contribution is rounded to ppm.
        r = total(v for k,v in d['cal'].items() if k.endswith('/'+name))
        require(numbers(r,'n brier high wrong')==(78336,*expected),name)
        print(name,'Brier %.6f'%(r['brier']/r['n']/1e6),'high-confidence errors',
              '%d/%d'%(r['wrong'],r['high']))
    for name,expected in [('forward',(860,100,92,100,860)),('chain',(323,197,40,44,327)),
                          ('set95',(768,0,0,0,768))]:
        require(numbers(rows[f'all/odd/drop/{name}/q5'],'h e first excluded twin_e')==expected,name)
    require(numbers(rows['all/odd/drop/forward/side'],'e any_e')==(85,49),'routine')
    require(rows['all/odd/drop/chain/side']['e']==59,'side deterioration')
    require(rows['all/odd/drop/set95/q1']['e']==91,'nominal coverage')


def balance(d,c):
    require(numbers(d['seal'],'synthetic archive blocks')==(192,276,468),'464d sources')
    for section in ('windows','returns'):
        index = d[section]
        for key,row in index.items():
            if key.startswith('all/'):
                require(total(index[p+key[3:]] for p in ('r04','r05','r06'))==row,key)
    for mode in ('full','drop'):
        for name in d['seal']['rules']:
            run = mode+'/'+name
            def stress(label):
                return d['stress'][run+'/'+label]
            require(total(stress('q5after'+n) for n in ('2','8'))==stress('q5'),run)
            for label in ('start','side',*(f'q{i}' for i in range(6))):
                s = stress(label)
                require(s['w']==192 and s['first']+s['excluded']<=192,run)
                require(s['h']+s['e']<=s['n'] and s['twin_e']+s['twin_h']<=s['n'],run)
                if label in ('q1','q2','q3','q4','q5'):
                    require(s['h']<=s['twin_e'],run)
                if name in ('symbol','forward'):
                    old = c['by'][f'all/odd/{run}/{label}']
                    require(all(old[k]==v for k,v in s.items()),(run,label))
            ret = total(d['returns'][f'all/{run}/q{q}'] for q in range(6))
            require(ret['n']==204783 and ret['h']+ret['e']<=ret['n'],run)
            if name!='set95':
                cal = d['cal'][run]
                require(cal['n']==ret['n'] and cal['wrong']<=min(ret['e'],cal['high']),run)
            w = [d['windows'][f'all/{run}/q{i}'] for i in range(6)]
            require([r['n'] for r in w]==[809,1049,628,358,191,81] and w[0]['empty']==809,run)
            for q,v in enumerate(w):
                old = d['windows'][f'all/{mode}/forward/q{q}']
                require(v['clean']+v['e']+v['empty']<=v['n'],run)
                require(v['gain']-v['lost']==v['clean']-old['clean'],run)
            if name in ('balance','forward'):
                balanced = name=='balance'
                full = mode=='full'
                require(numbers(stress('q5'),'n first h e twin_e')==
                        ((960,182,950,10,950) if balanced else (960,92,860,100,860)),run)
                require(stress('q5after2')['first']==(90 if balanced else 0),run)
                require(stress('side')['e']==((100 if full else 105) if balanced else (84 if full else 85)),run)
                require(ret['e']==(34 if balanced else (32 if full else 33)),run)
                require([v['clean'] for v in w]==[0,1043 if balanced else (1045 if full else 1044),
                                                  626,356,186,81],run)
                require(numbers(d['sessions'][run],'n false')==(276,10),run)
                expected = {'full/balance':(162689398,203863),'drop/balance':(166982806,203835),
                            'full/forward':(159477048,202877),'drop/forward':(161142132,202867)}
                require(numbers(cal,'brier high wrong')==(*expected[run],24),run)
        require(d['cal'][mode+'/balance']['brier']>d['cal'][mode+'/forward']['brier'],mode)
    print('464d short q4: first q5 0 -> 90/96, matched routine exclusions 950/960')


def preflight(e):
    # Only aggregate bounds can be checked. The digest of the original clocks
    # does not identify which two individual timestamps determined a paired hit.
    require(e['seal']['blocks']==32 and len(e['cost'])==14,'464e groups')
    labels = ('start','side','q0','q1','q2','q3','q4','q5')
    sizes = [80,477,112,60,63,55,64,43]
    steady = 'n w first excluded h e twin_e twin_h'
    for mode in ('full','drop'):
        sums = {}
        for method in e['seal']['rules']:
            key = mode+'/'+method
            def row(label):
                return e['by'][f'all/{key}/{label}']
            for label,n in zip(labels,sizes,strict=True):
                r = row(label)
                parts = [e['by'][f'{src}/{key}/{label}'] for src in ('r04','r05')]
                require(total(parts)==r and r['w']==16 and r['n']==n,(key,label))
                require(r['first']+r['excluded']<=16 and r['h']+r['e']<=n,(key,label))
                if label in labels[3:]:
                    require(r['twin_e']>=r['h'],(key,label))
                for count,first in [('h','first'),('local','first_local'),('paired','first_pair'),
                                    ('burst','first_burst'),('e','excluded')]:
                    require(0<=r[count]-r[first]<=n-16,(key,label,count))
                for ref,success,first in [('h','local','first_local'),('local','paired','first_pair'),
                                          ('local','burst','first_burst')]:
                    ref_first = 'first' if ref=='h' else 'first_local'
                    require(0<=r[ref_first]-r[first]<=r[ref]-r[success],(key,label,success))
                if method=='ready':
                    old = e['by'][f'all/{mode}/balance/{label}']
                    require(numbers(r,steady)==numbers(old,steady),(key,label))
            t = sums[method] = total(row(label) for label in labels)
            cost = e['cost'][key]
            require(numbers(cost,'n late lines')==(954,0,32) and cost['n']==t['n'],key)
            require(cost['sent']+cost['post']<=cost['work']<=cost['n']*cost['max'],key)
            require(0<=cost['init'] and cost['max']<250000000 and t['local']==t['h'],key)
            if method=='ready':
                require(numbers(row('q1'),'first excluded')==(0,16),key)
                require(numbers(row('q5'),'n h paired e first_pair twin_e')==(43,42,41,1,15,42),key)
                require(sum(row(q)['burst'] for q in labels[2:])==0,key)
        full = mode=='full'
        expect = (913,41,879,15,96) if full else (908,46,880,16,94)
        require(numbers(sums['ready'],'h e paired burst first_pair')==expect,mode)
        require(numbers(sums['balance'],'paired burst')==(0 if full else 1,0),mode)
        r,b = (e['cost'][mode+'/'+n] for n in ('ready','balance'))
        require(numbers(r,'work post init')==((43511700,37318100,1253200) if full else
                                              (43334000,37324600,1185500)),mode)
        require(b['work']==(13210500 if full else 13031200),mode)
        require(r['sent']<b['sent'] and r['work']>b['work'] and
                r['work']+r['init']>b['work']+b['init'],mode)
        print('464e',mode,'paired and cumulative hits',expect[2:4],'of 954, ready cost exceeds balance')


def finite(f,e):
    require(f['seal']['blocks']==224,'recombined blocks')
    for src,counts in [('r04',[28,221,1267]),('r05',[29,238,1200])]:
        require([f['seal']['prep'][src+'/'+k]['states'] for k in ('best','small','large')]==counts,src)
    deterministic='n w h e twin_e twin_h first excluded'
    for k,row in f['by'].items():
        pool,group,mode,rule,label=k.split('/')
        require(row['first']+row['excluded']<=row['w'] and row['h']+row['e']<=row['n'],k)
        require(row['burst']<=row['local']<=row['h'] and row['paired']<=row['local'],k)
        require(row['first_burst']<=row['burst'] and row['first_pair']<=row['paired'],k)
        require(row['first_local']<=row['first']<=row['h'],k)
        if pool=='all':
            require(total(f['by'][src+k[3:]] for src in ('r04','r05'))==row,k)
        if group=='known' and rule in ('balance','ready','open'):
            old=e['by'][k.replace('/known','')]
            require(numbers(old,deterministic)==numbers(row,deterministic),k)
        ref=f['by'][k.replace('/'+rule+'/','/balance/')]
        require(abs(row['h']-ref['h'])<=row['diff']<=row['n'],k)
        if rule in ('balance','ready'):
            require(row['diff']==0 and numbers(ref,deterministic)==numbers(row,deterministic),k)
    for k,clock in f['cost'].items():
        require(clock['late']==0 and clock['max']<250000000 and clock['sent']+clock['post']<=clock['work'],k)
        summary=total(v for p,v in f['by'].items() if p.startswith('all/'+k+'/'))
        require(summary['n']==clock['n']==(954 if k.startswith('known/') else 5990),k)
    for m,expected in [('full',(5686,304,5594,682,9)),('drop',(5652,338,5556,831,12))]:
        prefix='fresh/'+m+'/'
        def row(r,q):
            return f['by']['all/'+prefix+r+'/'+q]
        def all_rows(r):
            return total(row(r,q) for q in ['side','start']+[f'q{i}' for i in range(6)])
        r=all_rows('large')
        require(numbers(r,'h e paired burst diff')==expected,m)
        require(row('large','q1')['diff']+row('large','q2')['diff']==r['diff']>0,m)
        require(numbers(row('large','q5'),'n h e first twin_e')==(451,410,41,55,410),m)
        require(f['cost'][prefix+'large']['work']<f['cost'][prefix+'balance']['work'],m)
        require(r['burst']>all_rows('ready')['burst'],m)
        print('464f',m,'H/E/paired/burst/different',expected)


def main():
    b = source('464b','697973170e3bbb7fae77eb6882e8f0a84c4f518d','prerequisite',
               ('EXTERNAL464.md','external464.py'))
    a = source('464','0b04778a31e9162352f73bd837ab96c14095c476','confluence',('results464b.json',))
    c = source('464c','72a107127450327fc1da7c0fb955b0d8a5fb6324','forward',('results464.json',))
    d = source('464d','767a92e061ab82a6126783f45b4564ac3638d968','balance',('results464c.json',))
    e = source('464e','eb686d3fd7b0de71a6c03fa8e5ee019b9de87164','preflight',('results464d.json',))
    external()
    simultaneous(a)
    prerequisites(b)
    forward(c,b)
    balance(d,c)
    preflight(e)
    f = source('464f','02278325fc4949d05e1ef62c28a69e267cdf8fa7','finite',('results464e.json',))
    finite(f,e)
    print('464 through 464f aggregate checks passed')


if __name__=='__main__':
    main()
