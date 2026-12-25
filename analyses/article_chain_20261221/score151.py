"""Join reference phases only after reproducing the commitments in full."""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import sys

import capture151 as t
from capture151 import check, digest, read, save, HERE, p
import score149 as score

LOCK = '4c5b4becff5e213f9fe52b2d053f4e7486711419b04a4c7dd852697be1500ab3'
PRIOR = '518fdc4198eef3802f80afe7df50a5fcc3b437b952451d9bcf188a885d5496d3'


def reproduce(paths):
    check(digest(HERE/'sealed151b.json')==LOCK and digest(HERE/'score149.json')==PRIOR)
    lock = read('sealed151b')
    check(t.pins() == lock['pins'])
    runs = list(t.runs(*paths))
    h = sha256()
    for run in runs:
        h.update(p.pack(run)+b'\n')
    check(h.hexdigest()==lock['cases'] and t.pins()==lock['pins'])
    return runs


def triples(out, k):
    return [(v[k], True, False) for v in out]


def aggregate(stats, key, labels, old, pred):
    entry = score.counts(labels, pred)
    entry.update(score.changes(labels, old, pred))
    stats[key].update(entry)
    return entry


def evaluate(paths):
    batches = reproduce(paths)
    raw = list(p.m.source(paths[0]))
    stats, pairs, flags, tasks = (defaultdict(Counter) for _ in range(4))
    recent = {}
    for source,name,i,mode,rows,out in batches:
        archive = source=='archive'
        if archive:
            refs = score.ref.reference(raw[int(name)])
            labels = [r[3] for r in refs]
        else:
            labels = [0]*len(rows)
        check(len(rows)==len(out)==len(labels))
        base = triples(out,0)
        prefix = source+'/'+mode
        for flag, index in zip(('repeat','poll','strict'),(5,6,7)):
            flags[prefix][flag] += sum(r[index] for r in out)
        for k, variant in enumerate(t.METHODS):
            v = triples(out,k)
            key = prefix+'/'+variant
            counts = aggregate(stats,key,labels,base,v)
            if variant!='force':
                check(not counts['new_exclusion'] and not counts['gain'])
            if variant in ('poll','strict','force') and mode in ('empty','no_progress'):
                check(base==v)
            if archive:
                pairs[key].update(score.pair_counts(refs, v))
                for phase in range(6):
                    indexes = [j for j,q in enumerate(labels) if q==phase]
                    aggregate(stats,key+'/q'+str(phase),[phase]*len(indexes),
                              [base[j] for j in indexes],[v[j] for j in indexes])
            else:
                aggregate(stats,key+'/'+name,labels,base,v)
                for section in (key,key+'/'+name):
                    bag = tasks[section]
                    bag.update(tasks=1, with_exclusion=int(counts['excluded']>0),
                               with_correct=int(counts['right']>0),
                               all_correct=int(counts['right']==counts['n']),
                               changed_tasks=int(counts['changed']>0))
                    bag['max_recovered'] = max(bag['max_recovered'],counts['recovered'])
                    bag['max_excluded'] = max(bag['max_excluded'],counts['excluded'])
                    if counts['n']>bag['longest']:
                        bag['longest'] = counts['n']
                        bag['recovered_in_longest'] = counts['recovered']
                        bag['ties'] = 1
                    elif counts['n']==bag['longest']:
                        bag['ties'] += 1
                        bag['recovered_in_longest'] = max(bag['recovered_in_longest'],counts['recovered'])
                if mode=='clean':
                    recent[(source,name,i,variant)] = v
                if mode=='no_progress' and variant in ('base','repeat'):
                    check(recent[source,name,i,variant]==v)
    previous = read('score149')
    for m in t.a.old.MODES:
        check(pairs['archive/'+m+'/base'] == previous['pairs']['archive/'+m+'/split'])
        old = previous['groups']['archive/'+m+'/split']
        check(all(stats['archive/'+m+'/base'][k]==v for k,v in old.items()))
    check(all(stats['old/clean/base'][k]==v for k,v in previous['groups']['public/clean/split'].items()))
    check(tasks['old/clean/base']['with_exclusion']==previous['public_tasks']['split']['with_exclusion'])
    criteria = {}
    for prefix in ('old/clean/', 'new/clean/'):
        for method in ('poll', 'strict', 'repeat'):
            a,b = prefix+'base', prefix+method
            criteria[b] = (stats[b]['excluded'] < stats[a]['excluded']
                           and stats[b]['loss']==0 and tasks[b]['with_exclusion'] < tasks[a]['with_exclusion'])
    return dict(lock=LOCK, groups=stats, pairs=pairs, tasks=tasks, flags=flags, criteria=criteria)


if __name__ == '__main__':
    save('score151', evaluate(tuple(map(Path,sys.argv[1:4]))), sys.argv[4:])
