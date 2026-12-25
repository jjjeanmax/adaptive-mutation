"""Check the frozen outputs before joining scenario and client clocks."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import capture160 as f
from capture160 import p, c, b, read, save, digest, HERE, check, NAMES
import handover144 as timing
from score159b import reference, matching, quality, chronology

PIN = 'cbf59a49e4c05e1968e47d81476a8f811a291c50da3f36c245f49c6e824ca05e'


def recover(entry, n):
    stamp, packed = entry
    rows = p.unpack(packed)
    check(c.fingerprint(rows) == stamp and rows and
          all(len(x) == n and all(type(z) is int and 1 <= z <= 63 for z in x) for x in rows))
    return list(zip(*rows))


def external(groups, names):
    results = {}
    for part, traces in groups.items():
        by_name = {}
        unpacked = [recover(trace, len(names)) for trace in traces]
        for j, name in enumerate(names):
            totals = Counter()
            for group in unpacked:
                values = group[j]
                singles = [v for v in values if v.bit_count() == 1]
                active = sum(v != 1 for v in singles)
                excluded = sum(not v & 1 for v in values)
                totals.update(tasks=1, total=len(values), quiet=singles.count(1),
                              active=active, flagged=int(active>0),
                              excluded=excluded, touched=int(excluded>0))
            by_name[name] = dict(totals, passed=(totals['flagged']*20 <= totals['tasks'] and
                                               totals['quiet']*5 >= totals['total']*4))
        results[part] = by_name
    return results


def row(tally, value, q):
    expected = 1 << q
    tally['total'] += 1
    tally['right'] += int(value == expected)
    tally['excluded'] += int(not value & expected)
    tally['unknown'] += int(value != expected and bool(value & expected))
    tally['quiet'] += int(value == 1)


def changes(chunks, refs, masks, stats, delays):
    for change in chunks:
        for index in ('all', 'q'+str(change.phase)):
            timing.observations(change, refs, masks, stats[index], delays[index], {})


def compare(prior, current, old_pairs, new_pairs):
    diff = [current[k]['excluded'] - prior[k]['excluded'] for k in ('q0','q1','q2','q3','q4','q5')]
    right = current['all']['right']-prior['all']['right']
    q3 = current['q3']['right']-prior['q3']['right']
    pairs = new_pairs['all']['right']-old_pairs['all']['right']
    return dict(errors=diff, right=right, q3=q3, pairs=pairs,
                passed=min(right, q3, pairs)>0 and max(diff)<=0)


def evaluate(folder, root, tape, names):
    chrono = defaultdict(lambda:defaultdict(Counter))
    delays = defaultdict(lambda:defaultdict(lambda:defaultdict(list)))
    pairs = defaultdict(lambda:defaultdict(Counter))
    scores = defaultdict(lambda:defaultdict(Counter))
    detail = {}
    old = read('sealed159b')
    check(digest(HERE/'sealed159b.json')==f.BASE and old['program']==f.prior.pins())
    unknown = Counter()
    chronology.provenance(root)
    for part,i,record,rows,missing in c.batches(folder, root):
        unknown[part] += missing
        lost, *entry = tape.pop(f'{part}/{i}')
        outputs = dict(zip(names, recover(entry,len(names)), strict=True))
        check(lost==missing and all(len(v)==len(rows) for v in outputs.values()))
        if part == 'r08b':
            for mode in c.MODES:
                n, *trace = old['entries'][f'r08b/{i}/{mode}']
                check(n==0 and old['views'][2]=='screened')
                outputs['159b_'+mode] = recover(trace, len(old['views']))[2]
            refs = reference(record)
            matches = list(matching(refs, False))
            shift = chronology.ordering(record)
            chunks = list(timing.segments(record, refs, Counter()))
            labels = {part: [r[3] for r in refs],
                      'order': [r[4] if tag=='before' else r[3] for tag,r in zip(shift,refs,strict=True)]}
        else:
            labels = {part:b.conditional(record)[1]}
        for name, masks in outputs.items():
            for source, truth in labels.items():
                key = source+'/'+name
                by_q = scores[key]
                summary = Counter()
                for j,(value, q) in enumerate(zip(masks,truth,strict=True)):
                    for index in ('all','q'+str(q)):
                        out = by_q[index]
                        row(out,value,q)
                        if source=='r08b':
                            at, due = refs[j][:2]
                            out['room'] += int(at<due)
                            out['right_room'] += int(value==1<<q and at<due)
                            out['ties_excluded'] += int(not (value & (1<<q)) and refs[j][5])
                    if source=='r08b':
                        row(summary,value,q)
                if source!='r08b':
                    continue
                changes(chunks, refs, masks, chrono[name], delays[name])
                for q,left,right in matches:
                    check(truth[left]==0 and truth[right]==q)
                    for tag in ('all','q'+str(q)):
                        group = pairs[name][tag]
                        group['n'] += 1
                        correct = masks[left]==1 and masks[right]==1<<q
                        group['right'] += int(correct)
                        group['excluded'] += int(not masks[left]&1 or not masks[right]&(1<<q))
                        group['room'] += int(correct and refs[left][0]<refs[left][1]
                                             and refs[right][0]<refs[right][1])
                    summary['pairs'] += int(correct)
                detail[f'{i}/{name}'] = summary
    check(not tape and unknown=={'r08b':0, 'test':314, 'r06':1950})
    for key, counts in scores.items():
        source,name = key.split('/')
        check(counts['all']['total']==dict(r08b=6088,order=6088,test=24355,r06=168686)[source])
        if source=='r08b':
            check(pairs[name]['all']['n']==328 and chrono[name]['all']['changes']==108)
            if name.startswith('159b_'):
                mode = name.split('_')[1]
                previous = read('score159b')['results'][f'r08b/{mode}/screened']
                check(all(counts[k][s]==previous[k][s] for k in counts
                          for s in ('right','excluded','total','unknown')))
    comparisons = {mode:compare(scores['r08b/159b_'+mode],scores['r08b/'+names[0]],
                                pairs['159b_'+mode],pairs[names[0]]) for mode in c.MODES}
    timed = {name:{k:timing.summary(delays[name][k]['from_change']) for k in groups}
             for name,groups in chrono.items()}
    return dict(results=scores, unknown=unknown, per_run=detail, pairs=pairs, transitions=chrono,
                first_registration_ns=timed, criteria={k:quality(v) for k,v in scores.items()},
                comparisons=comparisons)


def score(folder, root):
    check(digest(HERE/'sealed160.json')==PIN)
    tape = read('sealed160')
    check(tape['base']==f.BASE and tuple(tape['names'])==NAMES and
          tape['model']==digest(HERE/'model160.json') and read('model160')['pins']==f.pins())
    result = evaluate(folder,root,tape['entries'],NAMES)
    return dict(result, seal=PIN, external=external(tape['external'],NAMES))


if __name__ == '__main__':
    save('score160',score(*map(Path,sys.argv[1:3])),sys.argv[3:])
