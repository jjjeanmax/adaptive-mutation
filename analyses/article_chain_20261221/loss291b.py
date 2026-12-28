"""Exploratory attribution on sealed outputs only, no fitting or threshold changes."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score246 as s
import capture291b as trial
from capture291b import a,c,check,ARMS,verify_or_write,HERE

OUT = HERE/'loss291b.json'


def status(mask, q=5):
    if mask==1<<q:
        return 'correct'
    if mask & (1<<q):
        return 'ambiguous'
    return 'excluded'


def run(folder,root):
    data = json.loads(trial.OUT.read_bytes())
    summary = json.loads((HERE/'score291b.json').read_bytes())
    check(a.c.digest(trial.OUT)==summary['forecast'])
    by_part = {}
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        tables = defaultdict(Counter)
        for i,rec in enumerate(source):
            ref,_,first,_ = s.evaluation(rec,part)
            cols = {mode:c.unpack(data['records'].pop(f'{part}/{i}/{mode}'),len(ARMS))
                    for mode in c.MODES}
            n = len(cols['clean'])
            losses = list(a.ARCH.m.losses(n,'bursts',i))
            check(len(cols['both_bursts'])==n)
            for j,q in ref:
                if q!=5:
                    continue
                group = ('missing' if losses[j] else
                         'previous4' if any(losses[max(0,j-4):j]) else 'clear4')
                for mode in c.MODES:
                    orig,_,new,*_ = cols[mode][j]
                    key = status(orig)+'_to_'+status(new)
                    tables[mode+'/'+group][key] += 1
                    tables[mode+'/all'][key] += 1
                    if j in first:
                        tables[mode+'/first'][key] += 1
                for name in ('base81','joint81'):
                    k = ARMS.index(name)
                    l,r = (status(cols[mode][j][k]) for mode in ('clean','both_bursts'))
                    tables[name+'/'+group][l+'_to_'+r] += 1
        for mode in c.MODES:
            cells = summary['results'][part+'/'+mode]
            main = tables[mode+'/all']
            for name,side in (('base81',0),('joint81',1)):
                expected = cells[name]['cells']['q5']
                check(main.total()==expected['n'])
                for label in ('correct','excluded'):
                    check(sum(v for k,v in main.items() if k.split('_to_')[side]==label)
                          ==expected[label])
        by_part[part] = dict(tables)
    check(not data['records'])
    return dict(forecast=summary['forecast'],parts=by_part)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
