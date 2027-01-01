"""Verify the frozen sources, paired outcomes and 461 handoff from aggregates."""
from collections import Counter
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_memory457 import HERE, ROOT, FOLDER, frozen, git, require, read


def source(tag, model, seal, extra=()):
    files = ['PLAN'+tag.upper()+'.md','capture'+tag+'.py','@phase_'+model+tag+'.py',
             '@tests/test_phase_'+model+tag+'.py',*extra]
    data = frozen(tag,files)
    key = FOLDER+'seal'+tag+'.json'
    require(git('show',seal+':'+key)==read(key).encode(),key)
    require(git('rev-parse',seal+'^').decode().strip()==data['seal']['program'],tag)
    git('merge-base','--is-ancestor',seal,'HEAD')
    return data


def release(d):
    def row(scene,g,arm,step='initial'):
        return d['totals']['/'.join((scene,g,step,arm))]
    groups = ('task','regular','r1','r2','r3')
    for arm,nums in zip(d['seal']['rules'],[
            (0,0,0,0,0,0),(108,216,1944,384,384,384),(108,216,1944,384,384,384),
            (216,108,1296,256,256,256),(204,102,0,0,0,256),
            (216,108,0,0,256,256),(216,108,1296,256,256,256)],strict=True):
        primary = row('stable','task',arm)
        require((primary['held'],primary['primary_missed'],
                 *(row('stable',g,arm)['missed'] for g in groups[1:]))==nums,arm)
    for name,n in [('binary',268),('effect',1552)]:
        require(sum(d['comparisons'][f'stable/{g}/initial/{name}']['diff']
                    for g in groups)==n,name)
    for c,expected in zip(d['seal']['conditions'],[(204,216,216,216)]*2+
            [(0,0,0,0)]*3+[(204,216,216,0),(0,196,216,196)],strict=True):
        require(row(c,'task','open')['available']==216,c)
        require(tuple(row(c,'task',r)['held'] for r in ('binary','phase','effect'))+
                (row(c,'task','phase','retry')['held'],)==expected,c)
    require(d['common']['phase']==dict(pairs=26112,h=0,same=26112),'identical inputs')
    require(d['ns']['open'][1]==300 and d['ns']['phase'][1]==3100,'read and issue')


def transition(d):
    for m,expected in [('full',(1345,1237,1493,1771,1613,1380,946,7875)),
                       ('loss',(1261,1134,1389,1855,1717,1300,939,8272)),
                       ('slow',(1334,1269,1332,1779,1725,1378,896,5457))]:
        def total(r):
            return sum((Counter(d['stages'][f'{m}/{r}/q{i}']) for i in range(6)),Counter())
        a,b,c = map(total,['both','modal','guard'])
        z = sum((Counter(v) for k,v in d['reliability'].items() if k.startswith(m+'/')),Counter())
        require(a['w']==b['w']==c['w']==3116 and z['n']==c['n'],m)
        require((a['clean'],b['clean'],c['clean'],a['excluded'],c['excluded'],a['first'],
                 c['first'],round(z['brier_ppm2']/1e6/z['n']))==expected,m)
    require(d['stages']['full/guard/q4']['h']==3804,'q4 loss')
    require(d['silent']['full/guard/q0']['clean']==112,'silent')
    r = d['reliability']['slow/5']
    require((r['changes'],r['n'],round(r['prob_ppm']/r['n']/1000))==(1035,2025,824),'calibration')


def transfer(d):
    rows = d['local']
    def r(group,name='prep',mode='stable'):
        return rows[f'{mode}/{group}/{name}']
    n = 0
    for k,v in rows.items():
        if not k.endswith('/prep'):
            continue
        direct = rows[k[:-4]+'binary']
        require(all(v[f]==direct[f] for f in direct if f not in ('late','timely_held')),k)
        require(v['timely_held']==0,k)
        n += v['n']
    require(n==28480 and sum(v['late'] for v in rows.values())==0,'volume')
    require(sum(v['timely'] for k,v in rows.items() if k.endswith('/prep'))==35,'before read')
    require(d['pairs']=={'split':dict(h=512,n=512,e=0,same=0),
                         'twin':dict(h=0,n=512,e=512,same=512)},'pair outcomes')
    for g,nums in [('task',(54,54,44,54)),('regular',(324,324,324,323)),
                   ('r1',(64,64,64,64)),('r2',(0,64,13,64)),('r3',(0,64,12,64)),
                   ('audit',(16,0,22,11))]:
        require(tuple(r(g,arm,mode)['h'] for mode in ('stable','loss')
                      for arm in ('phase','prep'))==tuple(i*8 for i in nums),g)
    require(r('audit')['e']==512 and r('audit')['missed']==256,'routine')
    require(r('task')['held']==216 and r('task','preserve')['held']==108,'primary')
    require(r('task',mode='after')['held']==r('task',mode='backup')['end_held']==0,'recovery')
    a = d['archive']
    for mode in ('full','loss'):
        require(sum(a[f'all/{mode}/prep/q{i}']['n'] for i in range(6))==231656,mode)
    for q,h,e,w,first,bad in [(0,145047,3339,1408,1270,105),(1,43052,3574,1200,1026,30),
                             (2,14223,274,727,394,270),(3,8337,0,413,413,0),
                             (4,7831,0,217,217,0),(5,1739,0,93,93,0)]:
        row = a[f'all/loss/prep/q{q}']
        require(tuple(row[f] for f in ('h','e','w','first','excluded'))==(h,e,w,first,bad),q)


def main():
    release(source('461','release','10514b0e74172401e66e2857e65428fa193b30df'))
    transition(source('461b','horizon','bdeff19a3d845ab8fad13005d7a2a5e5ab126dd0',
                      ('external461.py','EXTERNAL461.md')))
    transfer(source('461c','transfer','db0d959973ef6317e460e3b0d678d6e3029e6adf'))
    for f in ('REPORT461.md','EXTERNAL461.md','PLAN461.md','PLAN461B.md','PLAN461C.md'):
        for link in re.findall(r'\]\(([^)]+)\)',read(FOLDER+f)):
            if not link.startswith(('https://','#')):
                path = (HERE/link.split('#')[0]).resolve()
                require(path.is_relative_to(ROOT) and path.exists(),link)
    for f in ('PROJECT_MEMORY.md','LAB02_STATUS.md'):
        line = next(s for s in read(f).splitlines() if s.startswith('**') and FOLDER+'REPORT461.md' in s)
        require(all(token in line for token in ('0/216','512/512','0/512','0/28 480','64/64','465','1 493')),f)
    print('461 release, transition, transfer, links and memory checked')


if __name__=='__main__':
    main()
