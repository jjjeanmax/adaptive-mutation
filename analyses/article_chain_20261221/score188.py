"""Evaluate the frozen archive by jobs, matched jobs and whole revisions."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

from predict188 import HERE, check, forecasts, frozen, tasks, Record, infer


METHODS = ('age','approved','direct','combined','delayed','missing')


def result(answer,queue):
    return 'unknown' if answer is None else 'correct' if answer==queue else 'error'


def matched(jobs):
    # File order is lexicographic UUID order before removal of UUIDs.
    first = defaultdict(dict)
    for i,(name,_,start,queue,*_) in enumerate(jobs):
        check(queue in ('check','gate'))
        slots = first[name]
        if queue not in slots or (start,i)<slots[queue]:
            slots[queue] = start,i
    return [(v['check'][1],v['gate'][1]) for v in first.values() if len(v)==2]


def combine(one,two):
    if 'error' in (one,two):
        return 'error'
    return 'correct' if one==two=='correct' else 'unknown'


def tally(rows):
    counts = Counter(rows)
    check(set(counts)<={'correct','error','unknown'})
    return {k:counts[k] for k in ('correct','error','unknown')}


def score(data,methods=METHODS):
    metrics = {}
    counts = Counter()
    by_revision = []
    for edition,row,replies in data:
        if 'reason' in row:
            counts[row['reason']] += 1
            continue
        jobs = row['jobs']
        check(len(replies)==len(jobs))
        pairs = matched(jobs)
        approvals = [t for t,k in row['log'] if k=='approve']
        # Retrospective subgroup only. Never fed to infer().
        after = [j for j,(_,_,start,queue,*_) in enumerate(jobs)
                 if queue=='check' and any(t<start for t in approvals)]
        counts.update(revisions=1, jobs=len(jobs), check=sum(j[3]=='check' for j in jobs),
                      gate=sum(j[3]=='gate' for j in jobs), pairs=len(pairs),
                      paired_revisions=int(bool(pairs)), after=len(after),
                      revisions_after=int(bool(after)))
        scores = []
        check(all(len(x)==len(methods) for x in replies))
        for index in range(len(methods)):
            single = [result(answer[index],job[3]) for job,answer in zip(jobs,replies,strict=True)]
            paired = [combine(single[a],single[b]) for a,b in pairs]
            scores.append(dict(all=single,pairs=paired,after=[single[i] for i in after],
                               check=[x for j,x in zip(jobs,single,strict=True) if j[3]=='check'],
                               gate=[x for j,x in zip(jobs,single,strict=True) if j[3]=='gate'],
                               after_revision=[all(single[i]=='correct' for i in after)] if after else [],
                               revision=[all(x=='correct' for x in paired)] if pairs else []))
        by_revision.append(scores)
    for i,name in enumerate(methods):
        detail = {}
        for tag in ('all','check','gate','pairs','after','revision','after_revision'):
            cells = [x for scores in by_revision for x in scores[i][tag]]
            detail[tag] = sum(cells) if 'revision' in tag else tally(cells)
        metrics[name] = detail
    if methods!=METHODS:
        return dict(counts=dict(counts),methods=metrics)
    main = metrics['combined']
    passed = (main['pairs']['correct']>max(metrics[k]['pairs']['correct'] for k in ('age','approved'))
              and main['all']['error']<=metrics['approved']['all']['error'])
    return dict(counts=dict(counts),methods=metrics,passes_pair_rule=passed)


def withdrawal(dev):
    edition,row,_ = next(r for r in dev if r[0].document.task=='1016588')
    log = tuple(Record(edition,t,t,k) for t,k in row['log'])
    cutoff, = [r.event for r in log if r.kind=='withdraw']
    out = []
    for _,trigger,start,queue,end,aborted in row['jobs']:
        if queue!='gate' or not start<cutoff<end:
            continue
        during = infer(edition,trigger,start,log,complete=True)
        changed = infer(edition,trigger,cutoff+1,log,complete=True)
        check(during.continuing and not changed.continuing and during.combined==changed.combined)
        check(all(during.conditional_mask(1<<i)==1<<i and
                  changed.conditional_mask(1<<i)==63 for i in range(6)))
        out.append([start-cutoff,end-cutoff,aborted])
    return sorted(out)


def evaluate(folder):
    check(frozen(folder)==json.loads((HERE/'frozen188.json').read_bytes()))
    report = {}
    for dev in (False,True):
        records = [(scope,row,answers) for (scope,row),answers in zip(
            tasks(folder,dev),forecasts(folder,dev),strict=True)]
        if dev:
            report['dev'] = score(records)
            report['withdrawal'] = withdrawal(records)
        else:
            report['test'] = score(records)
            for project in ('nova','neutron'):
                report[project] = score([r for r in records if r[0].document.session==project])
    return report


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    report = evaluate(Path(sys.argv[1]))
    path = HERE/'score188.json'
    if sys.argv[2:]:
        with path.open('x',encoding='ascii',newline='\n') as f:
            print(json.dumps(report,indent=2),file=f)
    check(report==json.loads(path.read_bytes()))
    for split in ('test','nova','neutron','dev'):
        print(split,report[split]['counts'],report[split]['passes_pair_rule'])
        for name,m in report[split]['methods'].items():
            print(name,*(tuple(m[k].values()) for k in ('all','pairs','after')),m['revision'],m['after_revision'])
    print(report['withdrawal'])
