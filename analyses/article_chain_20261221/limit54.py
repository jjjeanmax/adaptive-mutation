"""Post-hoc identifiability bound for the measured, normalized directions only.

Grant zero latency and full knowledge of class frequencies to an oracle.
A correct singleton for one role excludes every other role in its class.
No outcome, trial condition or subsequent use record is an input feature.
"""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
DATA = HERE / 'obligation54'
sys.path.insert(0, str(DATA))
import verify54 as audit
import second54 as alt
from workflow_phase_review.task_department import ERRORS, resolve, unanimous
from workflow_phase_review.task_obligation import beneficiary
from workflow_phase_review.task_need import read_evidence


def capacity(items, budget):
    """Exact 0/1 maximum benefit from (benefit, exclusions) pairs."""
    best = [0] * (budget + 1)
    for value, cost in items:
        for i in range(budget, cost - 1, -1):
            best[i] = max(best[i], best[i-cost] + value)
    return best[-1]


def bounds(groups):
    totals = Counter()
    zero, other = defaultdict(list), []
    mixed = ambiguous = majority = 0
    for (kind, _), counts in groups.items():
        alt.require(kind in alt.ROLES[1:] and set(counts) <= {'q0', kind}, 'role partition')
        totals.update(counts)
        a, b = counts['q0'], counts[kind]
        if a and b:
            mixed += 1
            ambiguous += a+b
        majority += max(a, b)
        zero[kind].append((a, b))
        other.append((b, a))
    # Maximize the two objectives separately, each time ignoring the
    # requirement that the opposite side must also have enough successes.
    hi0 = sum(capacity(items, totals[k]//20) for k,items in zero.items())
    hi1 = capacity(other, totals['q0']//20)
    return dict(n=sum(totals.values()), groups=len(groups), mixed_groups=mixed,
                mixed_rows=ambiguous, best_total_no_exclusion_cap=majority,
                best_zero=hi0, required_zero=(4*totals['q0']+4)//5,
                best_others=hi1, required_others=sum((4*totals[k]+4)//5 for k in zero))


def feature(obs, result):
    """A read-only projection of the data available strictly before issue."""
    auth, debt, need, doc, effect = (result[k] for k in
                                    ('authority','debt','need','review','effect'))
    reads = [effect['at'], need['at'], auth['at'], debt['at'], doc['at']]
    cut = doc['at']+1  # integer ns, include the last read and no later sample
    alt.require(reads == sorted(reads) and obs['arrived'] <= reads[0]
                and cut <= result['reply']['answer']['tick'], 'cut')
    changed, = [a for a, units in effect['effects'] if units]
    def direction(account):
        alt.require(account in obs['assignment']['accounts'], 'unseen account')
        return int(account == changed)
    def vote(fn, *args, **kwargs):
        try:
            account = fn(*args, **kwargs)
        except ERRORS:
            return None
        return direction(account)
    kind = alt.mechanism(obs['key'][3], obs['work'])
    return (kind, obs['part'], direction(obs['assignment']['allowed']),
            direction(doc['doc']['allowed']), tuple(map(direction,read_evidence(obs,need,cut))),
            vote(unanimous,obs,doc,need,cut),
            auth['request'] is None, vote(resolve,obs,auth,receipts=True),
            debt['statement'] is None, vote(beneficiary,obs,debt,auth,doc,cut))


def timing(report, event, receipt):
    start = event['obs']['begin']
    result = event['result']
    points = (('query', receipt['query']), ('input', event['obs']['arrived']),
              ('cut', result['reply']['answer']['tick']), ('issued', result['issued']),
              ('received',receipt['received']), ('use',receipt['use']),
              ('finished',receipt['finished']))
    crossing = next((name for name, t in points if t-start >= alt.LIMIT_NS), 'on_time')
    report['first_late_stage'][crossing] += 1
    if crossing != 'on_time':
        alt.require(receipt['accepted'] is False, 'admitted after deadline')
        report['late_sessions'].add(event['obs']['key'][0])


def measure(root):
    audit.archive(root)
    refs = alt.reference_rows(root)
    sessions = alt.schedule(root,refs)
    events = alt.read_log(root/'events.jsonl','obs')
    receipts = alt.read_log(root/'received.jsonl')
    alt.require(events.keys() == refs.keys() == receipts.keys(), 'full coverage')
    groups = {mode: {name: defaultdict(Counter) for name in
                     ('current','own_prefix','paired_prefix')} for mode in alt.MODES}
    summary = {mode: dict(first_late_stage=Counter(),late_sessions=set()) for mode in alt.MODES}
    for mode, _, keys in sessions:
        previous = {}
        for part in (1,2):
            for i,k in enumerate(keys):
                row = k,part
                ev = events[row]
                f = feature(ev['obs'],ev['result'])
                earlier = () if part==1 else (previous[k],)
                pair = () if part==1 else (previous[keys[1-i]],)
                if part==2:
                    alt.require(max(receipts[a,1]['received'] for a in keys)
                                <= receipts[row]['query'], 'previous work available')
                for name, signature in (('current',(f,)), ('own_prefix',earlier+(f,)),
                                        ('paired_prefix',earlier+pair+(f,))):
                    groups[mode][name][f[0],signature][refs[row]['truth']] += 1
                if part==1:
                    previous[k] = f
                timing(summary[mode],ev,receipts[row])
    for mode,rec in summary.items():
        rec['late_sessions'] = len(rec['late_sessions'])
        for name, classes in groups[mode].items():
            rec[name] = bounds(classes)
            alt.require(rec[name]['n'] == 5120, 'missing observation')
    return summary


if __name__ == '__main__':
    out = {node:measure(DATA/node) for node in audit.PINS}
    path = HERE / 'limit54.json'
    if sys.argv[1:]==['--write']:
        with path.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(out,f,sort_keys=True,indent=2)
            f.write('\n')
    else:
        alt.require(not sys.argv[1:] and out==json.loads(path.read_bytes()),'changed bounds')
    for node, modes in out.items():
        for mode, summary in modes.items():
            print(node, mode, summary['paired_prefix'], summary['first_late_stage'])
