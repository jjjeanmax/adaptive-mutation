"""Loss audit. The estimator never receives a later state or its author."""
from collections import Counter
import itertools
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import hot415 as hot
from hot415 import Assignment, Change, WorkItem, check
from phase_prior_takes415 import PriorTakes
from channel368 import commit, digest

ARMS = ('last','silent','revoke','previous','recent','same_role')


def experiment():
    yield 'full',0,0
    for modulus in (4,8):
        for start in range(modulus):
            yield f'p{modulus}_{start}', modulus, start


def visible(docs, modulus, shift):
    seq = sorted((t,i,j,k,u if k.startswith(('LOCKED_FOR_','EXTENDED_FOR_')) else None)
                 for i,events in docs.items() for j,(t,k,u,_) in enumerate(events))
    ordinal = 0
    for t,i,j,k,u in seq:
        if k.startswith('LOCKED_FOR_'):
            if modulus and (ordinal-shift) % modulus < modulus//4:
                k,u = 'GAP_FOR_' + k.split('_FOR_')[-1],None
            ordinal += 1
        yield t,i,j,k,u


def prepare(events):
    # Score stable item keys only. No stream state is shared between variants.
    sources = PriorTakes()
    observed = {}
    guesses = {}
    last = {}
    attempts = Counter()
    saved = []
    for stamp,group in itertools.groupby(events,key=lambda x:x[0]):
        batch = list(group)
        cnt = Counter(k for _,k,*_ in batch)
        takes, unknown = {},{}
        for _,i,j,k,u in batch:
            if cnt[i]>1:
                continue
            if k.startswith('LOCKED_FOR_') and u is not None:
                takes[i] = Assignment(u,k.split('_FOR_')[-1].lower())
            if k.startswith('GAP_FOR_'):
                unknown[i] = k.split('_FOR_')[-1].lower()
        answer = sources.advance(stamp,unknown,takes)
        for _,i,j,k,u in batch:
            if i not in observed:
                observed[i] = {n:WorkItem() for n in ARMS[1:]}
                guesses[i] = set()
            state = observed[i]
            if cnt[i]>1:
                if k=='STATE_CHANGE':
                    saved.append([i,j,[None]*len(ARMS),[]])
                for holder in state.values():
                    holder.observe(Change.GAP)
                last.pop(i,None)
                guesses[i].clear()
                continue
            if k=='STATE_CHANGE':
                predicted = [last.get(i)] + [h.prediction for h in state.values()]
                saved.append([i,j,[(a.worker,a.role) if a else None for a in predicted],
                              sorted(guesses[i])])
            if i in takes:
                last[i] = takes[i]
                for holder in state.values():
                    holder.observe(Change.TAKE,takes[i])
                guesses[i].clear()
            elif i in unknown:
                attempts['loss'] += 1
                guesses[i].clear()
                for arm,holder in state.items():
                    if arm == 'silent':
                        continue
                    a = None if arm=='revoke' else getattr(answer[i],arm)
                    if a is None:
                        holder.observe(Change.GAP)
                    else:
                        holder.observe(Change.TAKE,a)
                        guesses[i].add(arm)
                        attempts[arm] += 1
            elif k.startswith('EXTENDED_FOR_') and u is not None:
                a = Assignment(u,k.split('_FOR_')[-1].lower())
                for arm,holder in state.items():
                    holder.observe(Change.RENEW,a)
                    if not holder.prediction:
                        guesses[i].discard(arm)
            else:
                for holder in state.values():
                    holder.observe(Change.RELEASE)
                guesses[i].clear()
    return dict(records=saved, attempted=dict(attempts))


def forecast(docs):
    return {key:prepare(visible(docs,modulus,shift)) for key,modulus,shift in experiment()}


def load():
    with hot.ThreadPoolExecutor(max_workers=2) as pool:
        selected = range(258,386)
        docs = hot.project(zip(selected, pool.map(hot.fetch, selected)))
    check(len(docs)>=100)
    return docs


def stamps(docs):
    return dict(tasks=len(docs), events=sum(map(len,docs.values())),
                input_hash=digest([[i, t.isoformat(), k, u, r] for i,d in docs.items()
                                   for t,k,u,r in d]))


if __name__ == '__main__':
    check(sys.argv[1:] in ([],['--verify']))
    docs = load()
    rows = forecast(docs)
    if sys.argv[1:]:
        seal = hot.json.loads((HERE/'seal415b.json').read_bytes())
        check(all(seal[k]==v for k,v in stamps(docs).items()))
        check(digest(rows)==seal['observations'] and len(rows)==seal['blocks'])
    else:
        commit(rows,stamps(docs),'seal415b.json')
    from score415b import score
    result = score(rows,docs)
    print(result['reference'], flush=True)
    hot.save('results415b.json',result)
