"""Cross-check 460 aggregates and the local handoff without raw records."""
from pathlib import Path
import re
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify_memory457 import HERE, ROOT, FOLDER, LAB, frozen, git, require, read


def total(table,key,fields=('n','h','e','timely')):
    vals = [v for k,v in table.items() if k.startswith(key)]
    require(bool(vals),key)
    return tuple(sum(r[f] for r in vals) for f in fields)


def check_changes(a,c):
    def previous(src,path):
        return git('show',src['seal']['program']+':'+path).decode()
    path = FOLDER+'capture460.py'
    old = previous(a,path)
    require(old.replace("(sub!='first' or early)","early")==read(path),'deadline correction')
    path = LAB+'phase_active_context460c.py'
    old = previous(c,path)
    require(old.replace('_active[ref] = False','_active[ref] = None')
            .replace('self._last is None:', 'self._last is None or self._active[ref] is None:')==read(path),
            'unobserved context correction')


def main():
    a = frozen('460',['PLAN460.md','@phase_reference460.py','@tests/test_phase_reference460.py'])
    b = frozen('460b',['PLAN460B.md','capture460b.py'])
    c = frozen('460c',['PLAN460C.md','capture460c.py'])
    d = frozen('460d',['PLAN460D.md','capture460d.py','@phase_claim460d.py','@tests/test_phase_claim460d.py',
                       'capture460.py','@phase_active_context460c.py','@tests/test_phase_active_context460c.py'])
    check_changes(a,c)
    doc = read(FOLDER+'REPORT460.md')
    for s, hits, errors, first in [
        ('transfer',670,0,160), ('own',670,0,160), ('ordinary_gap',0,670,0), ('inside',0,670,0),
        ('loss',538,0,128), ('restart',638,32,128), ('expired',670,0,160)
    ]:
        require(total(a['pairs'],s+'/all/transfer')==(670,hits,errors,0),s)
        require(a['pairs'][s+'/first/transfer']['h']==first and a['actions'][s]['diff']==0,s)
        require(f'| {hits} | {errors} | {first} |' in doc,s)
    require(sum(v['n'] for v in a['actions'].values())==12516,'calls')
    require(all(v['timely']==0 for v in a['phases'].values()),'strict')
    for offset,diff,pre in [(0,38,14),(10,45,20),(20,54,20),(30,53,18),(40,47,18)]:
        row = b['groups']['all/'+str(offset)]['ticks']
        require((row['records'],row['diff'],row['pre'],row['spent'],row['unspent'])==
                (276,diff,pre,pre,0),offset)
        require(f'| {offset} мс | {diff} | {pre} | 0 |' in doc,offset)
    require(all(r['first_ns']==0 for r in b['continuous'].values()),'intervals')
    require(b['continuous']['all/strict']['possible']==29,'intervals before R')
    require(b['groups']['all/0']['first']['before_any_request']==14,'before R')
    for mode,ns in [('stable',(256,256,249,256,1)), ('changed',(256,0,0,256,0)),
                    ('different',(128,0,0,0,0))]:
        rows = [v for k,v in c['pairs'].items() if k.startswith('transfer/'+mode) and '/chosen/' in k]
        x = (sum(v['n'] for v in rows)//2,)
        for when in ('dispatch','reader'):
            x += tuple(sum(v[f] for k,v in c['pairs'].items() if k.startswith('transfer/'+mode)
                           and '/'+when+'/chosen/' in k) for f in ('h','timely'))
        require(x==ns,mode)
    for group,expected in [('stable',(127,0,124,128)),('change',(0,0,118,127)),
                           ('after',(127,0,126,128)),('revised',(0,0,82,0)),
                           ('neighbour',(128,1,74,104)),('different_use',(0,0,0,0))]:
        k = 'transfer/'+group+'/'
        vals = tuple(total(d['pairs'],k+method+'/')[-1] for method in ('entry','reader','live','ready'))
        require(vals==expected and '| '+' | '.join(map(str,vals))+' |' in doc,group)
        require(total(d['pairs'],k+'ready/',('inclusive',))==(0,),group)
    for q,n,h in [(0,128,125),(1,64,58),(3,64,62)]:
        require(total(d['phases'],'transfer/change/live/q'+str(q))==(n,n,0,h),q)
    for result in (c,d):
        for k,r in result['pairs'].items():
            require(0<=r['timely']<=r['h']<=r['n']-r['e'],k)
            if not k.startswith('transfer/'):
                require(r['h']==0,k)
    for name in ('REPORT460.md','EXTERNAL460.md','PLAN460.md','PLAN460B.md','PLAN460C.md','PLAN460D.md'):
        for link in re.findall(r'\]\(([^)]+)\)',read(FOLDER+name)):
            if not re.match(r'[a-zA-Z]+:|#|/',link):
                target = (HERE / link.split('#')[0]).resolve()
                require(target.is_relative_to(ROOT) and target.exists(),link)
    for name in ('PROJECT_MEMORY.md','LAB02_STATUS.md'):
        line = next(s for s in read(name).splitlines() if FOLDER+'REPORT460.md' in s and s.startswith('**'))
        require(all(v in line for v in ('118/128','82/128','0/128','0/276','44 826')),name)
    print('460 inputs, first interventions, phase and timing comparisons, links and memory checked')


if __name__=='__main__':
    main()
