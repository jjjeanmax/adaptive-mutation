"""Join the fixed 226C forecasts with exercise intervals."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture226c as c
from capture226c import a, check, t, f, HERE, verify_or_write

LOCK = '2ae4623cf0de62b43bb0450e7b0a0c210e8d9e85c2af3316eedaba2d7e2e71b2'


def measure(mask, base, y):
    check(0 < mask < 64 and 0 < base < 64 and 0 <= y < 6)
    return dict(n=1, correct=int(mask==1<<y),
                excluded=int(not mask & (1<<y)),
                wrong=int(mask.bit_count()==1 and mask!=1<<y),
                ambiguous=int(mask.bit_count()!=1),
                lost=int(mask & base != base),
                changed=int(mask!=base),
                new_exclusion=int(bool(base & (1<<y)) and not mask & (1<<y)))


def record(out, refs, masks, run, pairs, first, cut):
    for arm,values in masks.items():
        cell = out[arm]
        for j,(row,value,baseline) in enumerate(zip(refs,values,masks['reference'],strict=True)):
            y = row[3]
            counts = measure(value[cut],baseline[cut],y)
            for key in ('all',f'q{y}',f'run_{run}'):
                cell[key].update(counts)
            if j in first:
                for key in ('first',f'first_q{y}'):
                    cell[key].update(counts)
        for q,l,r,_ in pairs:
            check(refs[l][3]==0 and refs[r][3]==q)
            both = values[l][cut]==1 and values[r][cut]==1<<q
            for key in ('pairs',f'pairs_q{q}',f'run_pairs_{run}'):
                cell[key].update(n=1,both=int(both))


def audit(root):
    data,masks = c.capture(root)
    check(verify_or_write(c.FILE,data,False)==LOCK)
    result = {}
    for mode in t.frozen.MODES:
        for index,cut in enumerate(t.frozen.CUTS):
            out = {k:defaultdict(Counter) for k in c.ARMS}
            for run,rec in enumerate(f.m.source(root)):
                refs = t.prior.reference(rec)
                pairs,first = t.prior.groups(refs)
                record(out,refs,masks[f'{run}/{mode}'],run,pairs,first,index)
            for arm,table in out.items():
                check(table['all']['n']==6088 and table['pairs']['n']==524)
                if arm in ('none','alternate','full'):
                    check(table['all']['lost']==table['all']['new_exclusion']==0)
                table['pass_before_time'] = [
                    y for y in range(6) if 5*table[f'q{y}']['correct']>=4*table[f'q{y}']['n']>0
                    and 20*table[f'q{y}']['excluded']<=table[f'q{y}']['n']]
            result[f'{mode}/{cut}'] = out
    return dict(script=a.c.digest(Path(__file__)),sealed=LOCK,cells=result,
                delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(HERE/'score226c.json',audit(Path(sys.argv[1])),len(sys.argv)==3))
