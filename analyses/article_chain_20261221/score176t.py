"""Strict receipt at the same instant for three already frozen projections."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
from random import Random
import sys

from score138 import matching, reference
from score167t import summary
from score168t import topic
from receipt173 import outcomes, add
from score174 import separate, compare
from window174 import bounds
import capture176t as run
from capture176t import HERE, a, c, check, digest, save, PROJECT, ARMS

TIME = 'a6ddb92d95a93abc17680cca55aa3b4229cd526786b6c0f9d8898655076d6e69'
QUALITY = '0fc91fe76260c9c704695b392ea055a528b6d3661d8b47be0d27e15f29b60e82'


def tally(table, tag, results, group):
    for i, j in ((0,1), (0,2), (1,2)):
        for k, kind in ((0,'live'), (1,'primary'), (3,'both')):
            key = f'{tag}/{PROJECT[i]}-{PROJECT[j]}/{kind}/{group}'
            compare(table[key], results[i][k], results[j][k])


def criteria(doc):
    scores, pairs = doc['scores'], doc['joint']
    out = {}
    for case in c.MODES:
        for n in a.SIZES:
            tag = f'{case}/{n}'
            base = f'{tag}/base'
            for name in PROJECT:
                key = f'{tag}/{name}'
                totals = scores[key+'/all']
                phases = [scores[key+f'/q{q}'] for q in range(6)]
                check(sum(row['n'] for row in phases) == totals['n'] == 6088)
                ok = [5*v['primary'] >= 4*v['n'] and 20*v['issue_excluded'] <= v['n']
                      for v in phases]
                result = dict(absolute=all(ok), by_phase=ok)
                if name != 'base':
                    delta = [v['primary'] - scores[base+f'/q{q}']['primary']
                             for q,v in enumerate(phases)]
                    joint = pairs[key+'/all']['primary'] - pairs[base+'/all']['primary']
                    check(sum(delta) == totals['primary'] - scores[base+'/all']['primary'])
                    result.update(delta=delta, pair=joint, relative=(
                        sum(delta)>0 and min(delta)>=0 and joint>0 and
                        not totals['new_exclusions'] and not totals['new_quiet']))
                out[key] = result
    for name in PROJECT[1:]:
        out[name] = all(out[f'{case}/256/{name}']['relative'] for case in ('single','bursts'))
    return out


def report(root):
    check(digest(HERE/'times176.json') == TIME and digest(HERE/'score176.json') == QUALITY)
    doc, archive, audit = c.read('times176'), run.forecasts(), c.read('score176')
    a.c.p.p.provenance(root)
    check(doc['forecasts'] == audit['seal'] == run.PIN and doc['pins'] == run.pins())
    check(doc['seed'] == run.SEED and tuple(doc['arms']) == ARMS and doc['sqlite'] == a.SOURCES)
    check(tuple(doc['names']) == PROJECT and doc['dll'] == run.LIBRARY)
    rng = Random(run.SEED)
    scores, own, pairs, changes, gaps, runs, windows = (defaultdict(Counter) for _ in range(7))
    ns = defaultdict(list)
    count = 0
    for i, record in enumerate(c.model.b.m.source(root)):
        refs = reference(record)
        matches = list(matching(refs,False))
        groups = c.r.batches(c.model.b.m.incoming(record))
        for case in c.MODES:
            lost, *trace = archive['entries'][f'r08b/{i}'][1][case]
            expected = run.expected(trace)
            hidden = tuple(c.r.losses(len(refs),case,i))
            check(len(refs)==len(hidden)==len(expected) and sum(hidden)==lost)
            fingerprint = sha256(run.flatten(expected)).hexdigest()
            for n in a.SIZES:
                tag = f'{case}/{n}'
                key = f'{tag}/{i}'
                check(doc['issued_hash'].pop(key) == fingerprint)
                tape = a.c.p.p.unpack(doc['batches'].pop(key))
                results = []
                for step, ((tick, batch), (order, arms, back)) in enumerate(zip(groups,tape,strict=True)):
                    planned = list(ARMS)
                    rng.shuffle(planned)
                    check(order==planned and len(arms)==3)
                    raw, triple, repeat = arms
                    for plain in (raw, repeat):
                        a.validate(plain, 0, (63,)*len(batch))
                    masks = separate(triple)
                    for pos, part in enumerate(masks):
                        a.validate(part, 2, tuple(expected[j][pos] for j,_,_ in batch), back)
                    count += len(arms)*len(batch)
                    meta, rows = triple
                    issued, decoded, published, sent, arrived, before, closed, ready = meta
                    for field, value in dict(compute=issued-back, ready=ready,
                            ready_after_issue=ready-issued, publication=published-issued,
                            cycle=closed, complete=closed-before, decode=decoded-arrived).items():
                        check(value>=0)
                        ns[tag+'/'+field].append(value)
                    if step+1 < len(groups):
                        gaps[tag].update(n=1,overrun=int(closed>groups[step+1][0]-tick))
                    for j, (index, _, _) in enumerate(batch):
                        check(index == len(results))
                        q = refs[index][3]
                        phase = f'q{q}'
                        view = 'missing' if hidden[index] else 'visible'
                        first, second = raw[1][j], repeat[1][j]
                        limit = bounds(rows[j], first[7], second[7])
                        initial = expected[index][0]
                        check(initial==63 if hidden[index] else len(set(expected[index]))==1)
                        flags = []
                        for label in ('all', phase, view):
                            windows[f'{tag}/{label}'].update(limit)
                        for name, (_, lines), predicted in zip(PROJECT,masks,expected[index],strict=True):
                            path = f'{tag}/{name}'
                            obs = lines[j]
                            bit = 1 << q
                            hits = outcomes(obs,q,first[7],second[7])
                            flags.append(hits)
                            check(not hits[1] or limit['delivered'])
                            for label in ('all', phase, view):
                                cell = scores[path+'/'+label]
                                check(tuple(topic(cell,obs,q,first,second,predicted,meta,2)) == hits[1:4])
                                cell.update(new_quiet=int(predicted==1 and q!=0 and initial!=1),
                                    new_exclusions=int(bool(initial & bit) and not predicted & bit),
                                    timely_exclusions=int(limit['delivered'] and not obs[10] & bit),
                                    correct_possible=int(limit['primary_possible'] and predicted==bit))
                                add(own[path+'/'+label],hits)
                            add(runs[f'{path}/{i}'],hits)
                        for label in ('all', phase, view):
                            tally(changes,tag,flags,label)
                        results.append(flags)
                check(len(results)==len(refs))
                for q,left,right in matches:
                    check(refs[left][3]==0 and refs[right][3]==q)
                    joint = []
                    for name,u,v in zip(PROJECT,results[left],results[right],strict=True):
                        both = tuple(l and r for l,r in zip(u,v,strict=True))
                        joint.append(both)
                        for label in ('all',f'q{q}'):
                            add(pairs[f'{tag}/{name}/{label}'],both)
                    tally(changes,tag,joint,'pairs')
    check(count==109584 and not doc['batches'] and not doc['issued_hash'])
    check(all(len(seq)==5120 for seq in ns.values()) and all(z['n']==5108 for z in gaps.values()))
    for key, cell in scores.items():
        case,n,name,label = key.split('/')
        if label not in ('visible','missing'):
            ref = audit['scores'][f'r08b/{case}/{name}'][label]
            check(ref['total']==cell['n'] and ref['right']==cell['issue_right']
                  and ref['excluded']==cell['issue_excluded'])
        check(cell['issue_right']==cell['correct']+cell['missing_correct'])
        check(cell['primary']==own[key]['primary']<=cell['correct_possible'])
        check(cell['present']==scores[f'{case}/{n}/base/{label}']['present'])
        if label=='all':
            check(pairs[key]['n']==328)
    result = dict(time=TIME,quality=QUALITY,n=count,scores=scores,own=own,joint=pairs,
                  changes=changes,gaps=gaps,per_run=runs,windows=windows,
                  ns={k:summary(v) for k,v in ns.items()},corporate_validation=None)
    result['criteria'] = criteria(result)
    return result


if __name__ == '__main__':
    save('score176t', report(Path(sys.argv[1])), sys.argv[2:])
