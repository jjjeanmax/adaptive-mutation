"""Post-collection controls only. Never feed an oracle into the observer."""
from collections import Counter, defaultdict

from policy40 import AGE, HERE40, OLD, PHASES, request_plan, resolve
from verify40 import SEALS, check, read, replay


def substitutions(sessions):
    totals = Counter()
    for spec,msgs,_,acks in sessions:
        if spec[2] not in OLD:
            continue
        history = {}
        for msg,ack in zip(msgs,acks,strict=True):
            f = msg['final']
            if ack['final']['applied'] >= msg['begin']+AGE:
                continue
            plans = request_plan(msg['frame'],msg['results'])
            earlier = None
            for plan,event in zip(plans,f['events'],strict=True):
                if not plan['ask']:
                    continue
                def use(proof):
                    return resolve(plan,[event[0],event[1],proof],msg['begin'],msg['tick'],f['tick'])
                check(event is not None and len(use(event[2]))==1,'invalid control input')
                task = tuple(plan['key'][:3])
                for kind,other in [('peer',earlier),('previous',history.get(task))]:
                    if other is None:
                        continue
                    check(other[1] < event[0],'future response')
                    proof = other[2]
                    if kind=='peer':
                        check(proof['key'][2]!=task[2] and proof['key'][4]==plan['key'][4],
                              'not a parallel job')
                    else:
                        check(proof['key'][4]=='1' and plan['key'][4]=='2','not a prior version')
                    check(use(proof)==plan['pair'],'accepted a different proof')
                    # Isolate binding from the independent check of response time.
                    changed = dict(event[2],key=proof['key'],ticket=proof['ticket'])
                    check(use(changed)==plan['pair'],'accepted a different binding')
                    totals[kind] += 1
                history[task] = earlier = event
    return dict(totals)


PAIRS = (('clean','common_fault'),('shared_grant','bad_check'),('no_handle','silent_pair'))


def collisions(rows):
    """Maximum correct forced answers from (operation, four bits, returned match).

    A complete (on-time) channel comparison only. The injected conditions split
    the analysis AFTER computation. Identifiers and ground truth are never features.
    """
    out = {}
    for pair in PAIRS:
        groups = defaultdict(Counter)
        for r in rows:
            if r['age'] >= AGE or r['mode'] not in pair:
                continue
            qj = 'q'+str(r['op'])
            roles = r['applied']['confirmed']
            check(roles in (['q0'],[qj]),'missing match on selected input')
            match = int(roles==[qj]) if r['sent_query'] else None
            groups[r['op'],r['code'],match][r['q']] += 1
        check(len(groups)==10 and all(set(c)=={'q0','q'+str(k[0])} for k,c in groups.items()),
              'opposite labels not represented')
        out[pair] = dict(groups=len(groups),best=sum(max(c.values()) for c in groups.values()),
                         n=sum(sum(c.values()) for c in groups.values()))
    return out


def conservative(op,code,roles):
    """Post hoc diagnostic rule. Does not read the mode, schedule or outcome."""
    if roles==list(PHASES):
        return roles
    pair = ['q0','q'+str(op)]
    check(pair[1] in PHASES[1:] and roles in ([pair[0]],[pair[1]],pair),'invalid candidates')
    return pair if code in ('0000','1111','000?','111?') else roles


def cost(rows):
    totals = Counter()
    for r in rows:
        original = r['applied']['confirmed']
        proposed = conservative(r['op'],r['code'],original)
        check(set(original)<=set(proposed),'created positive information')
        if original!=proposed:
            totals['lost' if original==[r['q']] else 'recovered_set'] += 1
        outcome = 'C' if proposed==[r['q']] else 'E' if r['q'] not in proposed else 'U'
        totals[outcome] += 1
    return [totals[k] for k in ('C','E','U','lost','recovered_set')]


if __name__=='__main__':
    for node,hashes in SEALS.items():
        sessions,tables = read(HERE40/node,hashes)
        rows = replay(sessions,tables)
        print(node,substitutions(sessions))
        print('conservative C E U lost restored-to-set',cost(rows))
        for modes,summary in collisions(rows).items():
            print(modes,summary)
