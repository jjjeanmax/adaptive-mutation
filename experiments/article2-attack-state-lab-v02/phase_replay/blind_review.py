"""Holder-side retrospective metrics for precommitted blind decisions."""
import argparse
from bisect import bisect_left
from collections import Counter
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent))
from phase_replay.blind_windows import CUT, MODELS, parse, pack, digest, roster, key, require


def read_labels(raw, counts):
    refs = {}
    for line in raw.splitlines():
        task = parse(line)
        require(type(task) is dict and set(task)=={'session','task','intervals'})
        scope = key(task)
        require(scope in counts and scope not in refs and type(task['intervals']) is list)
        last = 0
        spans = []
        for span in task['intervals']:
            require(type(span) is dict and set(span)=={'start_ns','stop_ns','phase'})
            start,stop,q = span['start_ns'],span['stop_ns'],span['phase']
            require(type(start) is int and type(stop) is int and last==start<stop and
                    (q is None or type(q) is int and q in range(6)))
            if spans and spans[-1][2] == q:
                # Splitting one episode (including a gap) must not change its score.
                spans[-1] = (spans[-1][0], stop, q)
            else:
                spans.append((start,stop,q))
            last = stop
        require(last==counts[scope]*CUT)
        refs[scope] = spans
    require(refs.keys()==counts.keys())
    return refs


def matrix():
    return [[0]*7 for _ in range(6)]


def stats(cm):
    n = sum(map(sum,cm))
    ok = sum(row[i] for i,row in enumerate(cm))
    unknown = sum(row[6] for row in cm)
    return dict(known=n,correct=ok,ambiguous=unknown,excluded=n-ok-unknown,confusion=cm)


def classify(ans):
    require(type(ans) is dict and set(ans)=={'possible','reason','probabilities'})
    p = ans['possible']
    require(type(p) is list and all(type(q) is int and q in range(6) for q in p) and
            (p==list(range(6)) or len(p)==1))
    require((len(p)==1)==(ans['reason']=='supported'))
    return p[0] if len(p)==1 else 6


def transition_counts(spans, calls):
    """Count known changes only. Null intervals break adjacency.

    Window labels use the left limit at each cut. The stronger paired
    criterion requires the last cut strictly before the change, strictly
    inside the old episode, and a hit strictly inside the new episode.
    A missing opportunity stays in the overall change denominator.
    """
    gaps = [b-a for a,b,q in spans if q is None]
    stats = dict(changes=0, without_opportunity=0, no_prior_cut=0, eligible_pairs=0,
                 unlabelled_intervals=len(gaps), unlabelled_ns=sum(gaps))
    hits = dict.fromkeys(MODELS, 0)
    paired = dict.fromkeys(MODELS, 0)
    for (old_start,_,prev),(start,stop,q) in zip(spans,spans[1:]):
        if prev is None or q is None:
            continue
        stats['changes'] += 1
        prior = (start-1)//CUT
        available = prior*CUT > old_start
        stats['no_prior_cut'] += int(not available)
        first = start//CUT+1
        final = min((stop-1)//CUT,(start+250_000_000)//CUT)
        if first > final:
            stats['without_opportunity'] += 1
            continue
        stats['eligible_pairs'] += int(available)
        for name in MODELS:
            hit = any(calls[i-1][name]==q for i in range(first,final+1))
            hits[name] += int(hit)
            paired[name] += int(hit and available and calls[prior-1][name]==prev)
    return dict(**stats, hits_by_cut_250ms=hits, paired_hits_by_cut_250ms=paired)


def review(plan_bytes, pin, results, sealed, labels, reference_pin):
    require(digest(plan_bytes)==pin and digest(results)==sealed and digest(labels)==reference_pin)
    plan,output = parse(plan_bytes),parse(results)
    counts = roster(plan)
    refs = read_labels(labels,counts)
    require(set(output)=={'version','plan_sha256','models','rows'} and output['models']==MODELS and
            output['plan_sha256']==pin and output['version']=='blind-decisions/1')
    answers = {k:[] for k in counts}
    for row in output['rows']:
        require(type(row) is dict and set(row)=={'session','task','window','answers'})
        scope = key(row)
        require(scope in counts and type(row['window']) is int and
                row['window']==1+len(answers[scope]) and row['answers'].keys()==MODELS.keys())
        answers[scope].append({k:classify(v) for k,v in row['answers'].items()})
    require(all(len(rows)==counts[key] for key,rows in answers.items()))
    total = {k:matrix() for k in MODELS}
    tasks = []
    totals = Counter()
    hits = Counter()
    paired = Counter()
    for scope,spans in refs.items():
        local = {k:matrix() for k in MODELS}
        unknown = 0
        ends = [t for _,t,_ in spans]
        calls = answers[scope]
        for i,row in enumerate(calls,1):
            q = spans[bisect_left(ends,i*CUT)][2]
            if q is None:
                unknown += 1
                continue
            for k,call in row.items():
                total[k][q][call] += 1
                local[k][q][call] += 1
        counts_i = transition_counts(spans, calls)
        hits.update(counts_i['hits_by_cut_250ms'])
        paired.update(counts_i['paired_hits_by_cut_250ms'])
        totals.update({k:v for k,v in counts_i.items() if isinstance(v, int)})
        tasks.append(dict(session=scope[0],task=scope[1],unlabelled=unknown,
                          results={k:stats(cm) for k,cm in local.items()}, **counts_i))
    return dict(version='blind-diagnostic/1',plan_sha256=pin,results_sha256=sealed,
                reference_sha256=reference_pin,timing='window boundary only',tasks=tasks,
                windows=sum(counts.values()), unlabelled=sum(t['unlabelled'] for t in tasks),
                hits_by_cut_250ms=hits,paired_hits_by_cut_250ms=paired,**totals,
                results={k:stats(cm) for k,cm in total.items()})


if __name__=='__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    for item in ('plan','plan_pin','decisions','decisions_pin','labels','labels_pin','dest'):
        cli.add_argument(item,type=str if item.endswith('_pin') else Path)
    a = cli.parse_args()
    output = pack(review(a.plan.read_bytes(),a.plan_pin,a.decisions.read_bytes(),
                         a.decisions_pin,a.labels.read_bytes(),a.labels_pin))
    with a.dest.open('xb') as f:
        f.write(output)
    print(digest(output))
