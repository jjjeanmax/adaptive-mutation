"""Post hoc diagnostics on previously captured input timestamps. No new wall time."""
from collections import Counter, defaultdict
import sys
import json
from versions66 import History, FailureAware
from run66 import HERE, CHANNELS, wire, check
sys.path.insert(0,str(HERE.parent))
from recount66 import lines, endpoint, verify_packet


def replay(mode):
    pins=json.loads((HERE/'hashes.json').read_bytes())[mode]
    plan,=lines(mode,pins,'plan.json')
    owner=lines(mode,pins,'owner.jsonl')
    receiver=lines(mode,pins,'receiver.jsonl')
    count=defaultdict(lambda:defaultdict(Counter))
    for n,e in enumerate(lines(mode,pins,'observed.jsonl')):
        check(e['index']==n)
        for i,p in enumerate(e['input']):
            k=p['attempt']
            early=e['outputs']
            sources={arm:FailureAware(p,e['grants'][i],exercise=True,at_most_one=arm=='one')
                     for arm in ('one','both')}
            stamps={a:History(k,p['cut']) for a in ('joint','guard','one','both')}
            traces={a:[] for a in stamps}
            for j,packet in enumerate([early,*e['updates'][i]]):
                verify_packet(packet,p['cut'],e['times']['pair'][3])
                if j:
                    msg=packet['message']
                    check(msg['source'] in CHANNELS and msg['attempt']==k)
                    for observer in sources.values():
                        observer.accept(msg,packet['receipt'])
                for a,h in stamps.items():
                    if a in sources:
                        result=sources[a].decide()
                    elif j:
                        result=packet['answers'][a]['lab']
                    else:
                        initial='checked' if a=='guard' else 'documents'
                        result=packet['answers'][i][initial]['lab']
                    revision=h.push(k,packet['received'],result)
                    check(revision['last_received'] is not None)
                    traces[a].append(revision)
            # Outcomes and the test conditions enter only after the history is built.
            o,r=next(owner),next(receiver)
            check(k==o['attempt']==r['attempt'])
            truth=endpoint(r,o,p['accounts'])[0]
            fault=plan['plan'][n][-1]
            groups=['control'] if i!=plan['lanes'][n] else ['primary',truth,fault,
                   'double' if fault=='combined' else 'at_most_one']
            if i==plan['lanes'][n] and plan['plan'][n][-2:] == ['none','clean']:
                groups.append('clean_none')
            for a,revisions in traces.items():
                def in_time(t):
                    return t<e['opened']+250_000_000 and (t<r['start'] if t==early['received']
                                                          else r['start']<t<r['finish'])
                tail=revisions[-1]
                before=in_time(tail['first_unchanged'])
                after=in_time(tail['last_received'])
                ph=tail['phases']
                hit=ph==[truth]
                wrong=len(ph)==1 and not hit
                check(not tail['automatic_defender_action_authorized'])
                for group in groups:
                    count[group][a].update(n=1,excluded=truth not in ph,single=len(ph)==1,
                        correct=hit,wrong=wrong,sum_width=len(ph),
                        same_first_ok=before and hit,same_first_error=before and wrong,
                        latest_ok=after and hit,latest_error=after and wrong,
                        early_recovered=before and not after and hit,
                        early_wrong=before and not after and wrong,
                        ambiguous=truth in ph and len(ph)>1)
                stamps[a].close()
    check(next(owner,None) is None and next(receiver,None) is None)
    verify=json.loads((HERE/'result.json').read_bytes())[mode]
    for group,source in [('primary','primary'),('control','controls'),('clean_none','normal')]:
        for arm in ('joint','guard'):
            if not verify[source]['total']:
                check(group not in count)
                continue
            measured=verify[source]['total'][arm]
            checked=count[group][arm]
            check(checked['latest_ok']==measured['timely'] and checked['excluded']==measured['excluded'])
    check(count['primary']['both']['excluded']==count['primary']['both']['single']==0)
    check(count['at_most_one']['one']['excluded']==0)
    return count


if __name__=='__main__':
    check(sys.argv[1:] in ([],['--record']))
    result={mode:replay(mode) for mode in ('smoke','full')}
    path=HERE/'sensitivity.json'
    if sys.argv[1:]:
        with path.open('xb') as f:
            f.write(wire(result))
    check(wire(json.loads(path.read_bytes()))==wire(result))
    for arm,values in result['full']['primary'].items():
        print(arm,dict(values))
