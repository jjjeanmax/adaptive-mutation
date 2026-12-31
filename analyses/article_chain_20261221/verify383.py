"""Cross-check aggregate identities offline, including censored transitions."""
from hashlib import sha256
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def read(key):
    return json.loads((HERE/(key+'.json')).read_bytes())


def check(ok):
    if not ok:
        raise ValueError('inconsistent aggregate')


def verify(suffix, size):
    seal = read('seal383'+suffix)
    result = read('results383'+suffix)
    blocks = seal['blocks']
    check(len(blocks)==size)
    check(sha256(json.dumps(blocks,separators=(',',':')).encode()).hexdigest()
          ==seal['conditional']==result['conditional'])
    data = result['groups']
    for group,arms in data.items():
        check(len({d['n'] for d in arms.values()})==1)
        for key,d in arms.items():
            n = d['n']
            check(0<=d.get('joint',0)<=d.get('correct',0)<=n-d.get('excluded',0))
            check(d.get('joint',0)<=d.get('linked',d.get('assigned',0))<=n)
            if 'gained' in d:
                check(d['correct']==arms['compact_known']['correct']+d['gained']-d['lost'])
                check(d['new_exclusion']<=d['excluded'])
                check(not d['wrong_lane'] or key=='swapped')
            if group.startswith('actual'):
                bound = n - d.get('no_bound',0)
                for r in ('0','1','10','50'):
                    check(d.get('clean_'+r,0)<=d.get('joint_'+r,0)<=d.get('phase_'+r,0)
                          <=d.get('window_'+r,0)<=bound)
                for t in ('clean_', 'joint_', 'phase_', 'window_'):
                    series = [d.get(t+r,0) for r in ('0','1','10','50')]
                    check(series==sorted(series,reverse=True))
        check(arms['absent']['joint']<=arms['number']['joint']<=arms['clock']['joint']
              <=arms['known' if suffix else 'new_known']['joint'])
    groups = [('all','all_q'),('transition','to_q')]
    if suffix:
        groups.append(('actual','actual_q'))
    for tag,prefix in groups:
        for arm,d in data[tag].items():
            for field,total in d.items():
                check(total==sum(data[prefix+str(i)][arm].get(field,0) for i in range(6)))
    return result


if __name__=='__main__':
    d = verify('',60)
    b = verify('b',24)['groups']
    check(d['groups']['all']['compact_known']['n']==sum(
        d['audit'][a+'_direct']-d['audit'][a+'_ambiguous'] for a in ('r04','r05')))
    for q,r in read('transitions369')['intervals'].items():
        v = b['actual_q'+q]['clock']
        check(v['n']==r['n'] and v.get('window_0',0)==r['early_bound'])
    offsets = read('burst383')['offsets']
    check([o['offset'] for o in offsets]==list(range(32)))
    check(sum(o['total'] for o in offsets)==200*28)
    check(sum(o['correct'] for o in offsets)==200*28+42*4)
    check(sum(o['hidden'] for o in offsets)==208*4)
    check(sum(o['passes_active'] for o in offsets)==11)
    for o in offsets:
        check(sum(o['joint'])==o['total'] and o['excluded']==0)
        check(o['passes_active']==all(n*5>=4*b['actual_q'+str(i)]['clock']['n']
                                       for i,n in enumerate(o['joint']) if i>0))
    for i in range(6):
        check(sum(o['joint'][i] for o in offsets)==28*b['actual_q'+str(i)]['clock']['joint_0'])
    for side in ('first','last'):
        part = read('globus383')[side]
        t = part['key_fields']
        check(part['records']==sum(part['excluded'].values())+t['starts'])
        check(t['certain_at_1ms']<=t['other_pending_result']<=t['possible_at_1ms'])
        check(t['only_ended_others']<=t['other_ended_waiting_for_result']<=t['other_pending_result'])
    print('OK 383, 383B, original interval counts and both Globus summaries')
