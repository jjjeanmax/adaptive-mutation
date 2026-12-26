"""Retrospective compatibility only. The client-to-request match is an oracle."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import predict198b as model
from score198 import project, unpack, count, adverse, check, c, digest, HERE, phase_gate, save

SEAL = '70bb340e7db837f560f7df77aa8b251f3bbf98a061a47680a97cf44a446bf0c7'


def evaluate(folder):
    check(digest(HERE/'sealed198b.json')==SEAL)
    source = c.read('sealed198b')
    check(source['pins']==model.pins())
    cells = defaultdict(lambda:defaultdict(Counter))
    changes = defaultdict(Counter)
    unbound = Counter()
    paired = Counter()
    for part in ('test','r06'):
        for i,rec in enumerate(model.archives.p.partition(folder,part)):
            raw,labels,no = model.archives.frozen.c.model.w.p.assigned(rec)
            check(raw==model.archives.historical_inputs(rec))
            unbound[part] += no
            for mode in ('single','bursts'):
                key = f'{part}/{mode}'
                row = source['records'].pop(f'{key}/{i}')
                a,b = (unpack({'masks':v},len(labels)) for v in row['columns'])
                paired[key] += len(a)
                for name in ('base','eligible','posts'):
                    marks = '0'*len(a) if name=='base' else row[name]
                    tag = key+'/'+name
                    if name!='base':
                        changes[tag+'/'+str(i)].update(forced=0,correct=0,wrong=0,
                            worst_gains=0,truthful_gains=0,truthful_losses=0,
                            new_exclusions=0,new_worst_exclusions=0)
                    outputs = project(a,b,marks)
                    for j,((x,y),q) in enumerate(zip(outputs,labels,strict=True)):
                        truth = 1<<q
                        metrics = dict(truthful=count(x,truth),worst=adverse(x,y,truth))
                        for arm,metric in metrics.items():
                            cell = cells[tag+'/'+arm]
                            cell['all'].update(metric)
                            cell[f'q{q}'].update(metric)
                            if marks[j]=='1':
                                cell['forced'].update(metric)
                                cell[f'forced_q{q}'].update(metric)
                        if marks[j]=='1':
                            changes[tag+'/'+str(i)].update(forced=1,correct=int(q==4),
                                 wrong=int(q!=4),worst_gains=int(q==4),
                                 truthful_gains=int(q==4 and a[j]!=16),
                                 truthful_losses=int(q!=4 and a[j]==truth),
                                 new_exclusions=int(q!=4 and bool(a[j]&truth)),
                                 new_worst_exclusions=int(q!=4 and bool(a[j]&b[j]&truth)))
    check(not source['records'])
    check(all(v['all']['n']==paired['/'.join(k.split('/')[:2])] for k,v in cells.items()))
    return dict(seal=SEAL,conditional=True,by_run_changes=changes,counts=cells,
                unbound=unbound,paired_equals_base=paired,
                phase_only={k:phase_gate(v) for k,v in cells.items()},
                external_incidents=None,received_before_use=None)


if __name__ == '__main__':
    save('score198b',evaluate(Path(sys.argv[1])),sys.argv[2:])
