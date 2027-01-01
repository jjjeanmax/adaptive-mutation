"""Recheck the sealed Lab02 462 series from local aggregates only."""
from collections import Counter
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_memory457 import FOLDER, frozen, git, require, read


def source(tag,seal,model=None,extra=()):
    files = ['PLAN'+tag.upper()+'.md','capture'+tag+'.py',*extra]
    if model:
        files += ['@phase_'+model+tag+'.py','@tests/test_phase_'+model+tag+'.py']
    doc = frozen(tag,files)
    key = FOLDER+'seal'+tag+'.json'
    require(git('show',seal+':'+key)==read(key).encode(),key)
    require(git('rev-parse',seal+'^').decode().strip()==doc['seal']['program'],tag)
    git('merge-base','--is-ancestor',seal,'HEAD')
    return doc


def numbers(row,fields):
    return tuple(row.get(k,0) for k in fields.split())


def archives(table):
    for k,row in table.items():
        if k.startswith('all/'):
            parts = [table[src+k[3:]] for src in ('r04','r05','r06')]
            require(all(sum(p.get(f,0) for p in parts)==n for f,n in row.items()),k)


def limits():
    # A uniform draw on this domain leaves four equally sized inverse images.
    classes = Counter((x>=512,x%2) for x in range(1024))
    require(len(classes)==4 and set(classes.values())=={256},'projection')
    # Matched roles must get the same action. Computing both predicates
    # weakly dominates denial. Raw access costs no routine result but leaks x.
    # Each retained exact-output case costs its corresponding error budget.
    repeats = 64
    n = 4*repeats
    budget = n//20
    best = max(repeats+a+b+both for both in range(budget+1)
               for a in range(budget-both+1) for b in range(budget-both+1))
    require((n,budget,best,(4*n+4)//5)==(256,12,88,205),'matched upper bound')
    print('projection 4 x 256, matched maximum 88/256, required 205/256')


def projection(d):
    limits()
    rows = d['totals']
    require(sum(d['counts'].values())==d['seal']['blocks']==1032,'lines')
    require(sum(v['n'] for v in rows.values())==762*20*8,'policy executions')
    for key,v in rows.items():
        mode,group,name = key.split('/')
        n = v['n']
        require(n==4*d['counts'][group] and 0<=v['fast']<=v['timely']<=v['held']<=n,key)
        require(v['end_held']==(0 if mode=='copy' else v['held']),key)
        if name=='open':
            require(v['held']==v['missed']==v['end_missed']==0,key)
        if name=='compatible':
            require(v['held']==n//4 and not v['missed'],key)
        if group in ('clean0','retry0','shared0'):
            twin = rows[f'{mode}/{group[:-1]}5/{name}']
            fields = 'project held miss1 miss2 missed end1 end2 end_missed end_held'
            require(numbers(v,fields)==numbers(twin,fields) and n==256,key)
            require(v['held']<=64+v['miss1']+v['miss2'],key)
    for key,p in d['pairs'].items():
        a = rows[key.rsplit('/',1)[0]+'/chain']
        b = rows[key]
        require(p['win']-p['lose']==a['timely']-b['timely'],key)
        require(p['extra']-p['leak']==a['end_held']-b['end_held'],key)
    for g in ('regular','task'):
        require(d['pairs'][f'stable/{g}/direct']['diff']==0,g)
    for name,h,t in [('chain',216,203),('direct',216,212),('late',216,1),
                     ('single',216,203),('compatible',54,54)]:
        v = rows['stable/task/'+name]
        require(numbers(v,'n held timely fast')==(216,h,t,0),name)
    require(sum(rows[f'stable/{g}/late']['correct_in_time'] for g in ('regular','task'))==3,'late')
    require([d['ns'][k][1] for k in ('fast','chain','direct','read','late')]==
            [100,1800,1800,2500,6800],'timing medians')


def channel_rows(d,mode,name):
    rows = [Counter(d['archive'][f'all/{mode}/{name}/q{i}']) for i in range(6)]
    total = sum(rows,Counter())
    require(total['n']==231656 and total['w']==4058,(mode,name))
    for r in rows:
        require(r['h']+r['e']+r['hidden']<=r['n'] and
                r['first']+r['excluded']+r['hidden_first']<=r['w'],(mode,name))
    return rows,total


def retained(d):
    archives(d['archive'])
    require(d['seal']['control']==dict(start=231656,prior_code=231062,groups=162),'chronology')
    for mode in d['seal']['offsets']:
        ref,base = channel_rows(d,mode,'prep')
        rows,total = channel_rows(d,mode,'retain')
        require(total['h']>=base['h'] and total['e']<=base['e'],mode)
        for i,(r,b) in enumerate(zip(rows,ref,strict=True)):
            delta = Counter(d['changes'][f'{mode}/retain/q{i}'])
            for f,plus,minus in [('h','gain','loss'),('e','new','fixed'),('first','first_gain','first_loss')]:
                require(r[f]-b[f]==delta[plus]-delta[minus],(mode,i,f))
            for n,h,e in [('n','h','e'),('w','first','excluded')]:
                require(5*r[h]>=4*r[n] and 20*r[e]<=r[n],(mode,i,n))
            if mode=='full':
                require(not delta['diff'],i)
        if mode=='loss':
            require(numbers(base,'h e')==(220229,7187) and numbers(total,'h e')==(230896,307),mode)
            require((ref[1]['e'],rows[1]['e'])==(3574,99),'q1')
            require(numbers(ref[2],'first excluded w')==(394,270,727),'prep')
            require(numbers(rows[2],'first excluded w')==(711,13,727),'retain')
    require(numbers(d['split']['r04/validation/loss/retain/q1'],'first excluded w')==(10,1,13),'validation')
    for field,tally in [('h',(0,0,162)),('e',(162,0,0)),('first',(7,39,116))]:
        r = sum((Counter(d['groups'][f'{s}/loss/{field}']) for s in ('r04','r05','r06')),Counter())
        require(numbers(r,'-1 0 1')==tally,field)


def channels(d,b):
    archives(d['archive'])
    require(sum(v['n'] for v in d['lanes'].values())==231656 and
            not any(v['unique'] for v in d['lanes'].values()),'lane attribution')
    for mode,target in [('full',(230881,278,0,0)),('loss',(230896,307,0,46101)),
                        ('delete',(174263,7128,46101,0)),('block_code',(230900,306,0,46373)),
                        ('block_delete',(180843,939,46373,0)),('mixed',(199601,1929,23096,23277))]:
        rows,total = channel_rows(d,mode,'retain')
        require(numbers(total,'h e hidden no_code')==target,mode)
        for i,r in enumerate(rows):
            key = f'all/{mode}/retain/q{i}'
            if mode in ('full','loss'):
                require(all(r[f]==n for f,n in b['archive'][key].items()),key)
            probe = d['probe'][key]
            for f in ('h','e','first','excluded'):
                require(0<=probe[f]-r[f]<=r['hidden' if f in ('h','e') else 'hidden_first'],key)
    for mode,expected in [('loss',(708,711,711)),('block_code',(541,576,711))]:
        require(tuple(channel_rows(d,mode,k)[0][2]['first'] for k in ('slot','typed','retain'))==expected,mode)


def replies(d):
    archives(d['stages'])
    archives(d['signals'])
    for mode in ('full','loss'):
        require(d['counts'][mode]==dict(n=204783,reset=1934),mode)
        stages = [d['stages'][f'all/{mode}/q{i}'] for i in range(6)]
        require([v['n'] for v in stages]==[809,1049,628,358,191,81],mode)
        require([v['clean'] for v in stages]==[0,1036 if mode=='full' else 1038,601,337,169,30],mode)
        require(stages[0]['empty']==809 and stages[3]['e']==19,mode)
        for rule,lead,stale in [('chain',18,31),('direct',18,31),('single',30,54)]:
            row = d['signals'][f'all/{mode}/{rule}']
            require(numbers(row,'sessions alarm q5 lead stops stale')==(276,0,81,lead,799,stale),rule)
            require(row['second']<=lead<=row['fresh']<=row['active']<=row['q5'],rule)


def jointly(d):
    require(d['all']['stages']==d['any']['stages'],'phase sets')
    for arm in ('all','any'):
        archives(d[arm]['stages'])
        archives(d[arm]['signals'])
        for mode,peak,disagreements in [('full',32,4473),('loss',40,4467)]:
            require(numbers(d['states'][mode],'receipts disagreement peak')==
                    (204889,disagreements,peak),mode)
            require(d[arm]['counts'][mode]==dict(n=204783,reset=0),mode)
            stages = [d[arm]['stages'][f'all/{mode}/q{i}'] for i in range(6)]
            require([v['n'] for v in stages]==[809,1049,628,358,191,81],mode)
            clean = [0,1034,610,341,169,36] if mode=='full' else [0,1036,612,342,169,36]
            require([v['clean'] for v in stages]==clean,mode)
            require([v['e'] for v in stages]==[0,1 if mode=='full' else 3,0,0,0,0],mode)
            require(stages[0]['empty']==809,mode)
            for i,rule in enumerate(('chain','direct','single')):
                v = d[arm]['signals'][f'all/{mode}/{rule}']
                alarm = [0,4 if mode=='full' else 2,7][i] if arm=='any' else 0
                lead,stale = (77,161) if arm=='any' else [(34,63),(35,66),(46,89)][i]
                require(numbers(v,'sessions alarm q5 lead stops stale')==
                        (276,alarm,81,lead,799,stale),rule)
                require(v['second']==v['lead']==v['fresh']<=v['active'],rule)
                require(v['ready']==v['fresh']+v['no_next']+v['censored'],rule)
                if arm=='any':
                    require(numbers(v,'q4 ready no_next censored active')==(191,177,89,11,81),rule)


def handoff():
    import re
    from verify_memory457 import HERE, ROOT
    for f in ('REPORT462.md','EXTERNAL462.md','PLAN462.md','PLAN462B.md','PLAN462C.md',
              'PLAN462D.md','PLAN462E.md'):
        for link in re.findall(r'\]\(([^)]+)\)',read(FOLDER+f)):
            if not link.startswith(('https://','#')):
                path = (HERE/link.split('#')[0]).resolve()
                require(path.is_relative_to(ROOT) and path.exists(),link)
    for f in ('PROJECT_MEMORY.md','LAB02_STATUS.md'):
        line = next(s for s in read(f).splitlines() if s.startswith('**') and FOLDER+'REPORT462.md' in s)
        require(all(token in line for token in ('711/727','77/81','161/799','36/81','0/809','203/216','212/216')),f)


def main():
    projection(source('462','1e090c26f6383ab0bcdfde44058d5a15a5c3bccc','projection'))
    b = source('462b','9c591b6ca12340d6e46dfa5a55d56b981a0aa167','retained')
    retained(b)
    channels(source('462c','b1ff7ddef6c6f215b6fcecdf023a8178a6e08a91','channels',
                    ('external462.py','EXTERNAL462.md')),b)
    replies(source('462d','9ac67ea52d9d45fdcc9346b5699ddbff606bef44',
                   extra=('@phase_projection462.py','@phase_retained462b.py','@phase_continuation451.py')))
    jointly(source('462e','bb7759183f8745f3bfa1d0d89e19390c1f2a01be',
                   extra=('capture462d.py','@phase_projection462.py','@phase_retained462b.py')))
    handoff()
    print('462 series, joint histories, links and memory checked')


if __name__=='__main__':
    main()
