"""Verify frozen sources and aggregate 463 results offline, without task logs."""
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify462 import source, numbers, require, read, FOLDER

METHODS=('supported','chain','direct','single','any_r')


def phase(first,last):
    for doc in (first,last):
        require(doc['seal']['blocks']==276,'sessions')
        for table in ('returns','windows'):
            for k,row in doc[table].items():
                if not k.startswith('all/'):
                    continue
                parts=[doc[table].get(src+k[3:],{}) for src in ('r04','r05','r06')]
                require(all(sum(p.get(f,0) for p in parts)==n for f,n in row.items()),k)
                field='h' if table=='returns' else 'clean'
                require(row[field]+row['e']+row.get('empty',0)<=row['n'],k)
                if '/supported/' in k and '/half/' not in k:
                    require(all(first[table][k][f]==last[table][k][f] for f in (field,'n','e')),k)
    for m in ['full','loss']:
        for rule,expected in [('union',36),('agreed',36),('pooled',61),('supported',62)]:
            row=first['windows'][f'all/{m}/{rule}/q5']
            require(numbers(row,'n clean')==(81,expected),rule)
        for rule,n in [('agreed',4),('pooled',51 if m=='full' else 70),('supported',3)]:
            require(first['sessions'][f'{m}/{rule}']['false']==n,rule)
        for p,(x,y) in zip(['uniform','empirical'],
                           [(25576,23025),(8026,6932)] if m=='full' else [(25313,22780),(8434,7294)]):
            key=m+'/'+p
            sums=sum(v['squared'] for k,v in first['cal'].items() if k.startswith(key+'/'))
            require(round(sums/204783)==x and round(first['sessions'][key]['avg']/276)==y,key)
        z=first['cal'][m+'/empirical/100']
        require(z['n']-z['correct']==(34 if m=='full' else 38),m)
    require(all(v==[32]*4 for v in first['cases'].values()),'negative')
    require(last['seal']['rules']==list(METHODS),'methods')
    for m,n in [('full',3),('loss',3),('half',5)]:
        def key(rule,q=5,src='all'):
            return f'{src}/{m}/{rule}/q{q}'
        windows,rows=last['windows'],last['returns']
        for rule,cnt,delta,err in zip(METHODS,[62,80,78,80,81],[341,0,41,7,30],[0,0,0,7,7],strict=True):
            require(numbers(windows[key(rule)],'clean n e')==(cnt,81,0),rule)
            require(sum(rows[key(rule,i)]['diff'] for i in range(6))==delta,rule)
            require(last['sessions'][m+'/'+rule]['false']==n+err,rule)
            require(rows[key(rule,0)]['e']==rows[key('supported',0)]['e']+err,rule)
            require(numbers(last['cases'][m+'/'+rule],'n h0 e0 h5 e5')==(256,64,192,192,64),rule)
        for q in range(6):
            w=windows[key('chain',q)]
            require(w['e']==windows[key('supported',q)]['e'] and not w['lost'],m)
            require(w['n']==[809,1049,628,358,191,81][q],m)
            require(w['clean']==dict(full=[0,1039,623,352,180,80],loss=[0,1040,623,352,180,80],
                                       half=[0,1037,622,348,180,80])[m][q],m)
            require(rows[key('chain',q)]['e']==rows[key('supported',q)]['e'],m)
        require(windows[key('chain',0)]['empty']==809,m)
        require(numbers(rows[key('chain')],'h e n')==(1507,0,1552),m)
        require(numbers(last['direction'][f'all/{m}/chain'],'up down same')==(16,0,260),m)
        for src,counts in zip(('r04','r05','r06'),[(4,4,4),(9,11,11),(49,65,66)]):
            require((windows[key('supported',5,src)]['clean'],
                     *numbers(windows[key('chain',5,src)],'clean n'))==counts,src)
    print('q5 36 -> 62 -> 80/81, q0 silent 0/809, matched routine exclusions 192/256')


def delivery(x,y):
    for doc in (x,y):
        require(doc['seal']['blocks']==doc['seal']['jobs']==60,'tasks')
        for k,r in doc['by'].items():
            if k.startswith('all/'):
                parts=[p for name,p in doc['by'].items()
                       if not name.startswith('all/') and name.endswith(k[3:])]
                require(r['n']==60 and all(sum(p.get(f,0) for p in parts)==n for f,n in r.items()),k)
    require([x['by']['all/full/'+r]['premature'] for r in ('parent','request','terminal')]==[57,32,0],'timing')
    require(numbers(x['by']['all/full/terminal'],'timely active_at_read stale_at_next foreign')==(60,48,10,0),'terminal')
    for m in ('late','wrong','missing'):
        require(numbers(x['by'][f'all/{m}/terminal'],'timely stale')==(0,60),m)
    for m,n,k in [('full',60,276),('drop',60,336),('restart',60,120),('outage',0,576)]:
        p=y['by'][f'all/{m}/push']
        r=y['by'][f'all/{m}/recover']
        require(p['timely']==(60 if m=='full' else 0),m)
        require(numbers(r,'n timely stale early foreign live lead queries')==(60,n,60-n,0,0,48,36,k),m)
    require([y['ns'][m+'/recover/delay'][2:] for m in ['drop','restart']]==[[45828200,47823900],[77378600,79753800]],'ns')
    print('60+60 tasks, full 60/60, recovered 60/60 twice, both paths lost 0/60')


def main():
    first=source('463','b21537267a02f79ecb47796cb5cc7e462d2b5861','consensus')
    one=source('463b','5b6c055bb1fecfb1f66cf2c3c8a8e76235bf98bf','lifecycle',('EXTERNAL463.md','external463.py'))
    two=source('463c','b21537267a02f79ecb47796cb5cc7e462d2b5861','recovery')
    last=source('463d','da6f975d0058f4d79871a2a81c06543f8d1fc09a','resolution',
                ('results463.json','results463b.json','results463c.json'))
    phase(first,last)
    delivery(one,two)
    for p in (FOLDER+'REPORT463.md','LAB02_STATUS.md','PROJECT_MEMORY.md'):
        section=read(p).split('463–463Г',1)[-1][:2300]
        require(all(v in section for v in ('80/81','192/256','0/809','60/60','0/60')),p)
    print('463 handoff checked')


if __name__=='__main__':
    main()
