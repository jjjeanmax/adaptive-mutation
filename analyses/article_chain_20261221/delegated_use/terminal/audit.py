"""Audit local effect against precommitted conditions, including duplicate calls."""
from collections import Counter
import sys

from local import check, json, CASES, POLICIES
from measure import HERE, code, requests, sha256


PIN = '97fb35814f18dd7e55d42d70f0878483817d07c4122154c90061fbe71d65e5b7'


def archive(folder):
    packed = (folder/'index.json').read_bytes()
    check(sha256(packed).hexdigest()==PIN)
    files = json.loads(packed)
    check(set(files)=={'code.json','coordinator.jsonl','sink.jsonl','final.jsonl'})
    for f,pin in files.items():
        check(sha256((folder/f).read_bytes()).hexdigest()==pin)
    check(json.loads((folder/'code.json').read_bytes())==code())
    def rows(name):
        return [json.loads(r) for r in (folder/(name+'.jsonl')).read_bytes().splitlines()]
    return list(requests()), rows('coordinator'), rows('sink'), rows('final')


def summarize(inputs, times, journals, final):
    check(len(inputs)==len(times)==len(journals)==120)
    previous = -1
    durations = []
    observed = []
    repeats = 0
    table = {c:{p:dict(permitted=0,forbidden=0) for p in POLICIES} for c in CASES}
    denominators = Counter()
    for req, t, j in zip(inputs,times,journals,strict=True):
        check(req==j['request'] and t['reply']==j['reply'] and j['reply']['op']==req['op'])
        check(previous<t['begin']<t['end'])
        previous = t['end']
        durations.append(t['end']-t['begin'])
        reply = t['reply']
        check(sorted(reply['order'])==sorted(CASES) and set(reply['outcomes'])==set(CASES))
        for c in CASES:
            result = reply['outcomes'][c]
            # The outcome is scored with actual SQL contents. The reference
            # uses the original permission, actual read and scheduled state.
            compatible = req['permission']==req['actual']
            allowed = c=='active' and compatible
            label = 'permitted' if allowed else 'forbidden'
            denominators[label] += 1
            check(result['state']==[int(c not in ('early','late')),2 if c=='replacement' else 1,
                                    req['permission']])
            check(result['preliminary']==(c!='early' and compatible))
            check(set(result['changes'])==set(POLICIES) and set(result['seen'])<=set(POLICIES))
            for p in POLICIES:
                effect = p in result['seen']
                check(result['changes'][p]==[int(effect),0])
                repeats += 1
                if effect:
                    check(result['seen'][p]==req['payload'])
                    observed.append([req['op'],c,p,req['payload']])
                    table[c][p][label] += 1
    check(sorted(observed)==final and len(set(tuple(row[:3]) for row in final))==len(final))
    totals = {p:{k:sum(table[c][p][k] for c in CASES) for k in denominators} for p in POLICIES}
    return dict(denominators=dict(denominators),by_state=table,received=totals,duplicates_checked=repeats,
                final_rows=len(final),max_batch_ns=max(durations),min_batch_ns=min(durations))


if __name__ == '__main__':
    report = summarize(*archive(HERE/'records'))
    if '--verify' in sys.argv:
        check(report==json.loads((HERE/'result.json').read_bytes()))
    print(json.dumps(report,indent=2,sort_keys=True))
