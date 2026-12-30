"""What still identifies the requested task after deleting a prior offer event?"""
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[1]/'experiments/article2-attack-state-lab-v02')]
from bpi349 import applications, SENT, check
import phase_request_submission as a

OUT = HERE/'bpid349.json'
KINDS = {'O_Create Offer':a.BACKUP, 'O_Created':a.CREATE, 'O_Returned':a.RETURNED,
         'O_Refused':a.CLOSED,'O_Accepted':a.CLOSED,'O_Cancelled':a.CLOSED,
         **{op:a.SENT for op in SENT}}
METHODS = ('sent','returned','closed')


def forecasts(prefix, cutoff, complete=True):
    return [a.available(prefix, b'application', cutoff, complete=complete, one_shot=True,
                        return_after_send=index>=1, terminal=index==2).unique()
            for index in range(len(METHODS))]


def replay():
    distributions = defaultdict(Counter)
    certainty = Counter()
    cohort = []
    for _, events in applications():
        before = None
        for t, op, who, version in events:
            if op not in SENT:
                continue
            matched = bool(before and before[1:3] == (op,who))
            if before:
                check(before[0]<t)
            before = (t,op,who)
            prefix = [(stamp, name, key) for stamp,name,_,key in events if stamp < t]
            # Rank among distinct observed times, not an identifier feature.
            history = [a.Fact(b'application', key.encode(), KINDS[name], pos, pos)
                       for pos, (_,name,key) in enumerate(prefix)]
            groups = ['all'] + (['matched'] if matched else [])
            choices = forecasts(history, len(history))
            target = version.encode()
            for method, guess in zip(METHODS, choices):
                for key in groups:
                    distributions[key+'/intact/'+method].update(
                        n=1, correct=guess==target, wrong=guess not in (None,target),
                        multi=guess is None)
            if not matched:
                continue
            robust = [guess==target for guess in choices]
            single_sent = [True]*3
            omission = Counter()
            for pos, fact in enumerate(history):
                name = ('created','create_offer','sent','returned','closed')[fact.kind]
                trial = forecasts(history[:pos]+history[pos+1:],len(history))
                for i,(method, guess) in enumerate(zip(METHODS, trial)):
                    distributions['matched/lost_'+name+'/'+method].update(
                        n=1, correct=guess==target, wrong=guess not in (None,target),
                        multi=guess is None)
                    robust[i] &= guess==target
                    if fact.kind == a.SENT:
                        single_sent[i] &= guess==target
                        omission[method] += guess==target
                if fact.kind==a.SENT:
                    omission['n'] += 1
                    # A strictly later observation of the very same object.
                    if any(y.version==fact.version and prefix[j][0]>prefix[pos][0]
                           and y.kind==a.RETURNED for j,y in enumerate(history)):
                        certainty['returned_after_lost_send']+=1
            for key in set(y.version for y in history if y.kind in (a.CREATE,a.BACKUP)):
                trial = [y for y in history if y.version!=key or y.kind not in (a.CREATE,a.BACKUP)]
                for aware in (False,True):
                    guess=forecasts(trial,len(history),complete=not aware)[-1]
                    distributions['matched/lost_joint/'+('gap' if aware else 'unannounced')].update(
                        n=1,correct=guess==target,wrong=guess not in (None,target),multi=guess is None)
            check(omission['n']>0)
            cohort.append((t,robust,single_sent,omission))
    cohort.sort(key=lambda x:x[0])
    split=cohort[len(cohort)//2][0]
    for t,robust,one,omission in cohort:
        for period in ('all','first' if t<split else 'last'):
            counts = distributions[period+'/stable']
            counts.update(n=1)
            for i, method in enumerate(METHODS):
                counts['all_'+method] += robust[i]
                counts['lost_sent_'+method] += one[i]
            distributions[period+'/by_loss'].update(omission)
    check(len(cohort)==4065)
    check(distributions['matched/lost_sent/sent']['multi']==5216)
    return dict(results=distributions, confirmations=certainty)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    raw = (json.dumps(replay(), sort_keys=True, indent=2)+'\n').encode()
    if sys.argv[1:]:
        with OUT.open('xb') as f:
            f.write(raw)
    check(raw==OUT.read_bytes())
    print(sha256(raw).hexdigest())
