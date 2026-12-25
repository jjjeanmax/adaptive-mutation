"""Post-hoc comparison with the earlier *diagnostic*, never with authority."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import score141b as earlier
from scored144 import PIN, trial, p, read, save, digest, check, HERE, ref, edges


def score(root):
    p.provenance(root)
    check(digest(HERE/'times144.json')==PIN
          and digest(HERE/'transitions141.json')==earlier.PIN)
    current = read(trial.NAME)
    past = read('transitions141')
    check(past['pins']==earlier.tr.pins() and current['pins']==trial.pins())
    prior = p.unpack(past['tape'])
    check(p.sha256(p.pack(prior)).hexdigest()==past['sha256'])
    rows,transitions = defaultdict(Counter),defaultdict(Counter)
    for i,run in enumerate(p.m.source(root)):
        refs = ref.reference(run)
        changes = list(edges.segments(run,refs,Counter()))
        for mode in trial.MODES:
            a = [r[1] for r in prior[f'{mode}/both/{i}']]
            b = [r[3] for r in p.unpack(current['batches'][f'256/{mode}/{i}'][1])]
            for old,new,x in zip(a,b,refs,strict=True):
                q = x[3]
                for part in ('all',f'q{q}'):
                    c = rows[f'{mode}/{part}']
                    c['n'] += 1
                    c['different'] += int(old!=new)
                    c['both_right'] += int(old==new==1<<q)
                    c['old_right'] += int(old==1<<q)
                    c['new_right'] += int(new==1<<q)
                    c['old_excluded'] += int(not old & (1<<q))
                    c['new_excluded'] += int(not new & (1<<q))
            for tag,masks in (('earlier',a),('new',b)):
                for change in changes:
                    for part in ('all',f'q{change.phase}'):
                        edges.observations(change,refs,masks,transitions[f'{mode}/{tag}/{part}'],
                                           defaultdict(list),{})
    return dict(pins=[earlier.PIN,PIN],rows=rows,transitions=transitions)


if __name__=='__main__':
    save('contrast144',score(Path(sys.argv[1])),sys.argv[2:])
