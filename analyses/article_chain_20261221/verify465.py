"""Reconcile saved 465 aggregates offline. No capture code or raw records."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from verify462 import source, numbers, require

RULES = ('balance','retain','latent','counted','bridge','both')
MODES = ('full','drop','thin','burst')
Q = tuple('q'+str(i) for i in range(6))
LABELS = ('start','side') + Q


def external():
    from external465 import calculate
    r = calculate()
    a = r['todyl']
    b = r['huntress_failed_access_windows']
    c = r['huntress_one_tenant_changes']
    require(numbers(a,'span_minutes reported_gap_minutes gap_percent_of_span')==
            (96,43,round(4300/96,3)),'Todyl intervals')
    require(numbers(b,'first_seconds second_seconds gap_seconds hull_seconds')==
            (11446,1545,4729,17720),'Huntress intervals')
    require(b['gap_percent_of_hull']==round(472900/17720,3),'Huntress gap')
    require(numbers(c,'succeeded failed constant_outcome_max_correct_percent')==
            (6,3,round(600/9,3)),'changes')
    require(r['matched_benign_and_incident_read_pairs_in_public_reports']==0,'pairs')


def collisions(d):
    expected = {
        'old/full':(43,395,37,3,0,40), 'old/drop':(40,225,35,2,0,37),
        'new/full':(14,73,13,0,1,12), 'new/drop':(11,37,10,0,1,9)}
    require(len(d['cells'])==18 and len(d['firsts'])==18*8,'views')
    for subset,targets in expected.items():
        group,mode = subset.split('/')
        views = ['one','two','prefix','kinds']
        edges = [('one','two'),('two','prefix'),('kinds','prefix')]
        if mode=='drop':
            views.append('restore')
            edges.append(('prefix','restore'))
            require(d['cells'][subset+'/kinds']==d['cells'][group+'/full/kinds'],subset)
        cells = {v:d['cells'][subset+'/'+v] for v in views}
        first = {}
        for v,c in cells.items():
            n = 5990 if group=='old' else 5946
            require(c['n']==n and c['mixed']<=c['keys']<=n and
                    c['mixed']<=c['unavoidable']<=min(n-c['keys'],c['unclear']-c['mixed']),subset)
            first[v] = []
            for lab in LABELS:
                row = d['firsts'][f'{subset}/{v}/{lab}']
                ref = d['by'][f'{subset}/balance/{lab}']
                require(numbers(row,'n h e')==numbers(ref,'w first excluded'),(subset,v,lab))
                require(row['mixed_h']<=row['h'] and row['mixed_e']<=row['e'] and
                        row['mixed_h']+row['mixed_e']<=row['overlap']<=96,(subset,v,lab))
                first[v].append(row)
            require(sum(r['overlap'] for r in first[v])<=c['unclear'],subset)
        for x,y in edges:
            require(cells[x]['keys']<=cells[y]['keys'] and all(
                cells[x][k]>=cells[y][k] for k in ('unclear','unavoidable')),(subset,x,y))
            require(all(a[k]>=b[k] for a,b in zip(first[x],first[y],strict=True)
                        for k in ('overlap','mixed_h','mixed_e')),(subset,x,y))
        p = first['prefix']
        require(all(not p[i]['overlap'] for i in (0,1,2,5,6,7)),subset)
        require((*numbers(cells['prefix'],'unavoidable unclear'),p[3]['overlap'],p[4]['overlap'],
                 sum(r['mixed_h'] for r in p),sum(r['mixed_e'] for r in p))==targets,subset)
    print('465 full prefix overlap q1/q2 old 37/3, new 13/0. Minimum singleton errors 43 and 14')


def profiles(d):
    b,f = (json.loads((HERE/('results'+tag+'.json')).read_text(encoding='utf8'))
           for tag in ('462b','464f'))
    require(d['seal']['blocks']==1032 and tuple(d['seal']['rules'])==RULES and
            tuple(d['seal']['modes'])==MODES,'dimensions')
    require(len(d['by'])==22*24 and len(d['lines'])==72,'coverage')
    cols = 'n w h e first excluded'
    size = {'old':(5990,768,192,192,192),'new':(5946,768,192,192,192),
            'archive':(231656,4058,648,594,564)}
    for group,(n,w,total,active,normal) in size.items():
        labs = Q if group=='archive' else LABELS
        for mode in MODES:
            for rule in RULES:
                tag = f'{group}/{mode}/{rule}'
                lines = d['lines'][tag]
                require(numbers(lines,'n active normal')==(total,active,normal),tag)
                rows = []
                for lab in labs:
                    k = tag+'/'+lab
                    r = Counter(d['by'][k])
                    rows.append(r)
                    same = d['by'][f'{group}/{mode}/balance/{lab}']
                    fields = 'n w hidden hidden_first after follows'
                    require(numbers(r,fields)==numbers(same,fields),k)
                    require(all(type(x) is int and x>=0 for x in r.values()),k)
                    require(r['h']+r['e']<=r['n']-r['hidden'] and
                            r['first']+r['excluded']<=r['w']-r['hidden_first'] and
                            r['restored']+r['wrong']<=r['follows']<=r['w']-r['hidden_first'] and
                            r['after_h']+r['after_e']<=r['after']<=r['n']-r['hidden'],k)
                    for a,b1,c,e in [('h','first','after_h','restored'),('e','excluded','after_e','wrong'),
                                     ('n','w','after','follows')]:
                        require(r[e]<=min(r[b1],r[c]) and r[b1]+r[c]-r[e]<=r[a],k)
                    if lab in Q[1:]:
                        # Every singleton attack hit excludes the identically observed benign twin.
                        require(r['h']<=r['twin_e']<=r['n']-r['hidden'] and
                                r['twin_e']>r['n']//20,k)
                    else:
                        require(r['twin_e']==r['e'],k)
                    if mode in ('full','drop'):
                        require(not r['hidden'] and not r['after'],k)
                        if rule in ('both','counted'):
                            ref = 'bridge' if rule=='both' else 'balance'
                            require(r==Counter(d['by'][f'{group}/{mode}/{ref}/{lab}']),k)
                        if group=='archive' and rule=='retain':
                            key = 'all/'+('full' if mode=='full' else 'loss')+'/retain/'+lab
                            require(numbers(r,cols)==numbers(b['archive'][key],cols),k)
                        if group=='old' and rule=='balance':
                            key = f'all/fresh/{mode}/balance/{lab}'
                            require(numbers(r,cols+' twin_e')==numbers(f['by'][key],cols+' twin_e'),k)
                s = sum(rows,Counter())
                require((s['n'],s['w'])==(n,w) and
                        lines['errors']<=min(normal,sum(x['e'] for x in rows[:-5])),tag)
                if group!='archive':
                    require(all(x['w']==96 for x in rows),tag)
    print('465 profiles match 462b and 464f. Every matched incident phase exceeds twin E budget')


def early(d):
    def rows(tag,labs=Q):
        return [Counter(d['by'][tag+'/'+q]) for q in labs]
    for tag,a,b,e1,e2 in [('old/full',55,48,14,136),('old/drop',55,48,19,141),
                          ('new/full',58,66,95,154),('new/drop',59,66,106,170)]:
        x,y = (rows(tag+'/'+r,LABELS) for r in ('balance','bridge'))
        require((x[-1]['first'],y[-1]['first'],y[2]['first'])==(a,96,b),tag)
        require((sum(r['e'] for r in x[:3]),sum(r['e'] for r in y[:3]))==(e1,e2),tag)
        require(y[-1]['twin_e']==y[-1]['n']==y[-1]['h'],tag)
    for mode,missing,first_missing,follow,restored,wrong,passed in [
        ('thin',46101,640,531,(345,369,504,502,424,504),(186,26,27,29,107,27),
         ('100110','000111','010111','101111','000111','111111')),
        ('burst',45402,598,134,(101,102,121,127,103,120),(33,8,13,7,31,14),
         ('100111','110111','010111','110101','110111','110110'))]:
        for i,rule in enumerate(RULES):
            tag = f'archive/{mode}/{rule}'
            r = rows(tag)
            require(numbers(sum(r,Counter()),'hidden hidden_first')==(missing,first_missing),tag)
            require(numbers(sum(r[1:],Counter()),'follows restored wrong')==
                    (follow,restored[i],wrong[i]),tag)
            def gate(row,n,h,e):
                return 5*row[h]>=4*row[n] and 20*row[e]<=row[n]
            require(''.join(str(int(gate(v,'w','first','excluded'))) for v in r)==passed[i],tag)
            require(not all(gate(v,'n','h','e') for v in r),tag)
        print('465',mode,'first q1-q5 after gap',restored,'of',follow,'in seal order')


def response(b):
    pairs={'separate':('queue','sorted'),'partial':('partial','sorted'),
           'sorted':('sorted','sorted'),'shared':('queue','queue'),'reverse':('sorted','queue')}
    require(b['seal']['calls']==256*2*2*3*2*6==36864,'endpoint calls')
    require(len(b['by'])==144 and len(b['matched'])==120 and len(b['traces'])==144,'counts')
    for tag,x in b['by'].items():
        disp,m,p,q,r=tag.split('/')
        y=b['cost'][tag]
        require(y['n']==x['n']==256 and y['strict']<=x['h']<=256-x['e'],tag)
        require(y['late']==0 and y['max']<250000000,tag)
        if r in ('deny','open'):
            require(x['h']==x['e']==0 and x['withheld']==(256 if r=='deny' else 0),tag)
            continue
        t=b['traces']['/'.join((disp,m,p,'ratio' if r=='safe' else r,'16'))]
        require(numbers(x,'h e')==numbers(t,'follow fixed' if q=='q0' else 'fixed follow'),tag)
        require(x['withheld']==t['fixed']+int(r=='safe')*t['unsure'],tag)
    for tag,x in b['traces'].items():
        require(x['n']==x['follow']+x['fixed']+x['unsure']==256,tag)
        require(x['follow']<=x['ever_follow']<=256 and x['fixed']<=x['ever_fixed']<=256,tag)
    for tag,x in b['matched'].items():
        disp,m,setting,r=tag.split('/')
        left,right=pairs[setting]
        a=b['by'][f'{disp}/{m}/{left}/q0/{r}']
        z=b['by'][f'{disp}/{m}/{right}/q5/{r}']
        require(x['loss']==a['withheld'] and x['prevent']==z['withheld'],tag)
        require(max(0,a['h']+z['h']-256)<=x['both']<=min(a['h'],z['h']),tag)
        if left==right:
            require(x['both']==0 and x['same']==256 and x['loss']==x['prevent'],tag)
    for key,expected in [('separate/ratio',(222,0,228)),('partial/ratio',(39,53,228)),
                         ('separate/majority',(101,0,101)),('separate/last',(127,6,128)),
                         ('shared/ratio',(0,0,0)),('sorted/ratio',(0,228,228)),
                         ('reverse/ratio',(0,228,0)),('separate/safe',(222,6,256))]:
        require(numbers(b['matched']['random/full/'+key],'both loss prevent')==expected,key)
    require(b['matched']['fixed/full/separate/ratio']['prevent']==0,'fixed')
    require(numbers(b['matched']['random/drop/separate/ratio'],'both loss prevent')==(217,0,228),'drop')
    require([b['cost'][f'random/{m}/{p}/q{q}/ratio']['strict']
             for m in ('full','drop') for p,q in (('queue',0),('sorted',5))]==[243,225,243,224],'strict')
    print('465b separate 228/256 prevented, identical sorted 228/256 routine losses')


def lag(c,d):
    modes=('thin','burst','ten','three')
    rules=('power','retain','direct','phase','wrong')
    require(c['seal']['blocks']==1032 and tuple(c['seal']['rules'])==rules
            and tuple(c['seal']['modes'])==modes,'465c seal')
    require(len(c['by'])==440 and len(c['paired'])==24,'465c size')
    for tag,raw in c['by'].items():
        row=Counter(raw)
        require(all(isinstance(v,int) and v>=0 for v in raw.values()),tag)
        g,m,r,q=tag.split('/')
        if m in modes[:2] and r in rules[:2]:
            require(d['by'][tag.replace('power','counted')]==row,tag)
        same=c['by'][f'{g}/{m}/power/{q}']
        keys='n w hidden hidden_first after follows'
        require(numbers(row,keys)==numbers(same,keys),tag)
        for total,hit,bad,miss in [('n','h','e','hidden'),('w','first','excluded','hidden_first'),
                                    ('after','after_h','after_e',None),('follows','restored','wrong',None)]:
            require(0<=row[hit]+row[bad]+row.get(miss,0)<=row[total],tag)
        for sub,all_ in [('follows','after'),('follows','w'),('after','n'),('w','n'),
                          ('restored','after_h'),('wrong','after_e'),('after_e','e'),
                          ('after_h','h'),('restored','first'),('wrong','excluded')]:
            require(row[sub]<=row[all_],tag)
        if q in ('q0','side','start'):
            require(row['twin_e']==row['e'],tag)
        else:
            require(row['h']<=row['twin_e'],tag)

    def rows(g,m,r):
        return [Counter(c['by'][f'{g}/{m}/{r}/{q}']) for q in (Q if g=='archive' else LABELS)]

    for tag,x in c['paired'].items():
        g,m,r=tag.split('/')
        a=sum(rows(g,m,'phase'),Counter())
        b=sum(rows(g,m,r),Counter())
        n=648 if g=='archive' else 192
        require(x['n']==n and x['gain']+x['lost']<=n and x['extra']+x['fixed']<=n,tag)
        require(numbers(x,'dh de')==(a['h']-b['h'],a['e']-b['e']),tag)
    expected=[(184905,650,14673,'000111','101111',222,502,531),
              (185627,627,3153,'111010','110111',114,126,134),
              (207794,707,7691,'111111','111111',103,206,220),
              (207766,687,1032,'111111','111111',55,74,77)]
    for m,ref in zip(modes,expected,strict=True):
        table={r:rows('archive',m,r) for r in rules}
        total=sum(table['phase'],Counter())
        def mask(n,h,e):
            return ''.join('1' if x[n]*4<=x[h]*5 and x[e]*20<=x[n] else '0'
                           for x in table['phase'])
        require(total['n']==231656,m)
        require((total['h'],total['e'],sum(x['e'] for x in table['wrong']),
                 mask('n','h','e'),mask('w','first','excluded'),
                 sum(x['restored'] for x in table['direct'][1:]),
                 *numbers(sum(table['phase'][1:],Counter()),'restored follows'))==ref,m)
        print('465c',m,'H/E, overcount E, all/first gates, direct/phase/follows',ref)
    for r,out in [('power',(104,323,2551)),('phase',(427,0,404))]:
        a=rows('archive','burst',r)
        require((*numbers(a[3],'after_h after_e'),a[0]['e'])==out,r)


def main():
    d = source('465','2332b51f451c430f953650f1de82d3caa15a3da7','censor',
               ('EXTERNAL465.md','external465.py'))
    external()
    collisions(d)
    profiles(d)
    early(d)
    b = source('465b','2401aae1c07b0e37fb1f118dafe6543024972dac','response',('results465.json',))
    response(b)
    c = source('465c','72dc1e1af2e6aa478422d07370cd2d2dfe981868','lag',('results465b.json',))
    lag(c,d)
    print('465 aggregate checks passed')


if __name__=='__main__':
    main()
