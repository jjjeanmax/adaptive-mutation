"""Only after both freezes: match passive observations to the archived labels."""
from collections import Counter, defaultdict
from pathlib import Path
import base64
import sys
import zlib

import predict197 as p
import time197 as t
from predict197 import HERE, check, digest, c, saved, save
from score194 import compare, count

TIME = '10d2a50c8f36d6a1d37b9a5c6aee7cc0adc3e9ec03809fbb9893635b70e74b19'


def unpack(rec, n):
    raw = zlib.decompress(base64.b64decode(rec['masks'],validate=True))
    check(len(raw)==n and all(1<=x<=63 for x in raw))
    return raw


def timing(groups, rows):
    """Can local processing finish in each archived inter-arrival gap?"""
    out = Counter()
    free = start0 = groups[0][0]
    for j, ((at, batch), (issue, update)) in enumerate(zip(groups,rows,strict=True)):
        check(all(type(x) is int and x>=0 for x in (issue,update)))
        free = max(free, at) + issue + update
        out.update(n=1, issue_ns=issue, update_ns=update)
        if j+1==len(groups):
            continue
        next_at = groups[j+1][0]
        check(next_at>at>=start0)
        out.update(gaps=1, updated_late=int(at+issue+update>=next_at),
                   with_queue_late=int(free>=next_at))
    return out


def evaluate(refs, matched, missing, groups, masks, old, target, delta, run):
    end = next((batch[-1][0] for _,batch in groups if any(missing[j] for j,_,_ in batch)),
               len(refs)-1)
    for j,(row, value, base) in enumerate(zip(refs, masks, old, strict=True)):
        phase = row[3]
        truth = 1<<phase
        score = count(value, truth)
        for k in ('all',f'q{phase}','boundary' if row[5] else 'interior',
                  'hidden' if missing[j] else 'visible',
                  'after' if j>end else 'through_first'):
            target[k].update(score)
        delta.update(compare(base, value, truth))
        run.update(score)
    for q,a,b in matched:
        for k in ('pairs',f'pairs_q{q}'):
            target[k].update(n=1, both=int(masks[a]==1 and masks[b]==1<<q),
                             exclusion=int(not masks[a]&1 or not masks[b]&(1<<q)))


def phase_gate(cell):
    return [v['n']>0 and 5*v['correct']>=4*v['n'] and 20*v['excluded']<=v['n']
            for v in (cell[f'q{i}'] for i in range(6))]


def better(x,y):
    return (x['q3']['excluded']<y['q3']['excluded']
            and x['all']['correct']>y['all']['correct']
            and x['all']['false_quiet']<=y['all']['false_quiet'])


def report(root):
    check(digest(HERE/'sealed197.json')==t.SEAL and digest(HERE/'times197.json')==TIME)
    sealed, times = c.read('sealed197'), c.read('times197')
    check(times['forecasts']==t.SEAL and times['script']==digest(Path(t.__file__))
          and times['pins']==sealed['pins']==p.pins() and times['seed']==sealed['seed']==p.SEED)
    scores,runs = [defaultdict(lambda:defaultdict(Counter)) for _ in range(2)]
    logs,changes,clocks,damage = [defaultdict(Counter) for _ in range(4)]
    known = c.read('fault194')['results']
    initial = c.read('sealed194b')['records']
    gates = {}
    for i,tag,groups,tape,refs,matched,missing in saved.verified(root):
        if not tag.endswith('/256') or tag.startswith('clean/'):
            continue
        mode = tag.split('/')[0]
        prefix = f'{mode}/{i}'
        prior = zlib.decompress(base64.b64decode(initial[prefix]['columns'][0],validate=True))
        for fault in p.FAULTS:
            base = f'{prefix}/{fault}/'
            old = unpack(sealed['records'][base+'trust'], len(refs))
            for rule in p.RULES:
                rec = sealed['records'].pop(base+rule)
                key = f'{mode}/{fault}/{rule}'
                masks = unpack(rec, len(refs))
                if fault=='intact':
                    check(prior==masks)
                if fault in ('new','other','absent','flip','shared','intact'):
                    end = next((batch[-1][0]+1 for _,batch in groups
                                if any(missing[j] for j,_,_ in batch)),len(refs))
                    check(masks[:end]==prior[:end])
                check(sum(missing)==rec['log']['hidden'])
                logs[key].update(rec['log'])
                if fault in p.TIMED:
                    rows = saved.a.c.p.p.unpack(times['timings'].pop(base+rule))
                    clocks[key].update(timing(groups, rows))
                for ref, orig, mask in zip(refs,prior,masks,strict=True):
                    damage[key].update(compare(orig,mask,1<<ref[3]))
                evaluate(refs,matched,missing,groups,masks,old,scores[key],
                         changes[key],runs[key][str(i)])
    check(not times['timings'] and not sealed['records'])
    for key,cell in scores.items():
        check(cell['all']['n']==6088 and cell['pairs']['n']==328
              and cell['boundary']['n']==138 and len(runs[key])==12)
        check(sum(cell['all'][k] for k in ('correct','uncertain','wrong'))==6088)
        check(changes[key]['changed']<=cell['after']['n'])
        if key in clocks:
            check(clocks[key]['n']==5120 and clocks[key]['gaps']==5108)
    for mode in ('single','bursts'):
        key = mode+'/new/'
        baseline = scores[key+'trust']
        for k in ('all', *(f'q{i}' for i in range(6))):
            check(all(known[mode+'/all/answer'][k][metric]==v
                      for metric,v in baseline[k].items()))
        gates[mode] = {against:better(scores[key+'receiver'],scores[key+against])
                       for against in ('trust','early')}
    return dict(predictions=t.SEAL, local_timing=TIME, intact_sources_match_194b_under_both_losses=True,
                changes_from_intact_194b=damage,
                scores=scores, runs=runs, changes_from_trust=changes, history=logs,
                by_phase_before_timing={k:phase_gate(v) for k,v in scores.items()},
                benefit_new_number=gates, local=clocks, end_to_end=None,
                real_incidents=None)


if __name__ == '__main__':
    save('score197',report(Path(sys.argv[1])),sys.argv[2:])
