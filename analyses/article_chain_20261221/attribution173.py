"""Separate changes to the chosen set from changes in receipt, by family.

Never use family, role, the reference phase or delivery stamps for inference.
This diagnostic consumes sealed measurements and can only run after capture.
"""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score173t as timing
from score173t import check,digest,HERE,read,save,reference,matching,within,driver,c,a
from transfer172 import partition

QUALITY='1a49ed6520e541877463c2f5aea289b240b2f27a34d8fe3f6a025851aea308d7'
TIMING='38c710b0697751a32b639f09af284c25439d07e4185d6290f71535f3532a992c'


def diff(cell,old,new,changed):
    check(not (changed and old))
    label = 'changed' if changed else 'same'
    cell.update(n=1,left=int(old),right=int(new),gain=int(new and not old),
                loss=int(old and not new),both=int(new and old))
    cell[label] += 1
    cell[label+'_gain'] += int(new and not old)
    cell[label+'_loss'] += int(old and not new)


def report(root):
    check(digest(HERE/'score173.json')==QUALITY and digest(HERE/'score173t.json')==TIMING
          and digest(HERE/'times173.json')==timing.TIME)
    d,clocks = driver.forecasts(),read('times173')
    sc,tt = read('score173'), read('score173t')
    check(d['parent']==driver.driver.PIN and sc['seal']==tt['forecasts']==driver.PIN)
    check(clocks['pins']==driver.pins() and tt['time']==timing.TIME)
    records = list(c.model.b.m.source(root))
    families = partition(records)['family']
    result = defaultdict(Counter)
    for ix,r in enumerate(records):
        family, = [j for j,run in enumerate(families) if ix in run]
        refs = reference(r)
        matched = list(matching(refs,False))
        for mode in c.MODES:
            _,*trace = d['entries']['r08b/'+str(ix)][1][mode]
            _,base,chosen,_ = driver.masks(trace)
            for n in a.SIZES:
                key = f'{mode}/{n}/'
                tape = a.c.p.p.unpack(clocks['batches'].pop(key+str(ix)))
                vals = []
                for _,arms in tape:
                    for raw,b,t,other in zip(*(arm[1] for arm in arms),strict=True):
                        j = len(vals)
                        target = refs[j][3]
                        check((base[j]==chosen[j] or base[j]==63) and
                              (not t[11] or t[10]==chosen[j]) and (not b[11] or b[10]==base[j]))
                        bits = [(mask==1<<target,*within(row,target,raw[7],other[7])[:2])
                                for mask,row in ((base[j],b),(chosen[j],t))]
                        vals.append((bits,base[j]!=chosen[j]))
                        for metric,(x,y) in zip(('issued','live','primary'),zip(*bits),strict=True):
                            for label in ('all',f'q{target}',f'family{family}'):
                                diff(result[key+metric+'/'+label],x,y,base[j]!=chosen[j])
                check(len(vals)==len(refs))
                for q,left,right in matched:
                    (x,s),(y,u) = vals[left],vals[right]
                    for j,metric in enumerate(('issued','live','primary')):
                        for label in ('all',f'q{q}',f'family{family}'):
                            diff(result[key+metric+'/pairs/'+label],x[0][j] and y[0][j],
                                 x[1][j] and y[1][j],s or u)
    check(not clocks['batches'])
    for key,cell in result.items():
        check(cell['right']==cell['left']+cell['gain']-cell['loss'])
        check(cell['gain']==cell['changed_gain']+cell['same_gain'] and cell['loss']==cell['same_loss'])
        mode,n,metric,*suffix = key.split('/')
        if suffix[-1].startswith('family'):
            continue
        for name,side in (('base','left'),('chosen','right')):
            paired = len(suffix)==2
            label = suffix[-1]
            if metric=='issued':
                cells = sc['pairs'][mode+'/'+name] if paired else sc['scores']['r08b/'+mode+'/'+name]
                expected = cells[label]['right']
            else:
                channel = 'joint' if paired else 'own'
                expected=tt[channel][f'{mode}/{n}/{name}/{label}'][metric]
            check(cell[side]==expected)
    return dict(script=digest(Path(__file__)),timing=TIMING,quality=QUALITY,
                runs_by_family=families,counts=result,corporate_validation=None)


if __name__=='__main__':
    save('attribution173',report(Path(sys.argv[1])),sys.argv[2:])
