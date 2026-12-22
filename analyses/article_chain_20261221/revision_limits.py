"""Paired packet loss and operation swaps. Explicit finite-sample ceilings."""
from collections import Counter, defaultdict
import argparse
import json
from pathlib import Path
import sys

if __package__:
    from . import verify_revision as v, operand_limits
else:
    import verify_revision as v
    import operand_limits

sys.path.insert(0,str(v.ROOT.parents[2]))
from workflow_phase_review.revision_decision import RevisionDecision
from workflow_phase_review.task_revision import Observer, uncertain

HERE = Path(__file__).resolve().parent
MODES = ('original','no_second_audit','neighbour_audit','second_at_cut')


def ceilings(groups):
    budget = operand_limits.exact_budget(groups)
    total = sum(groups.values(),Counter())
    return dict(observed_groups=len(groups), operations=sum(total.values()),
                mixed_groups=sum(len(g)>1 for g in groups.values()),
                unrestricted=sum(max(g.values()) for g in groups.values()),
                required={p:(4*total[p]+4)//5 for p in v.PHASES},
                **budget)


def outcome(counter, phases, label):
    counter['operations'] += 1
    counter['correct'] += int(phases==[label])
    counter['wrong'] += int(len(phases)==1 and label not in phases)
    counter['excluded'] += int(label not in phases)
    counter['ambiguous'] += int(len(phases)>1)


def report():
    data = v.frames()
    aggregate = {mode:{'steps':{str(i):Counter() for i in v.PARTS},
                       'roles':{p:Counter() for p in v.PHASES},'scope':Counter()} for mode in MODES}
    groups = {str(i):defaultdict(Counter) for i in v.PARTS}
    collapsed = defaultdict(Counter)
    paired = Counter()
    for pos in range(v.N):
        base = pos*3
        actions = data[base:base+3]
        identity = {k:actions[0]['pred'][k] for k in ('session','task','operation','version')}
        # Play the four streams first. No condition, label or future outcome is passed in.
        stored = {}
        for mode in aggregate:
            raw,refined = Observer(identity),RevisionDecision(identity)
            answers = []
            for part,f in enumerate(actions,1):
                tick = f['pred']['tick_ns']
                audit = f['audit']
                if part==2 and mode=='no_second_audit':
                    audit = None
                if part==2 and mode=='second_at_cut':
                    audit = dict(audit,arrived_ns=tick)
                if part==2 and mode=='neighbour_audit':
                    # Use the neighbour payload in the current envelope. Only identity and
                    # content can expose this wrong join, not the arrival time of a later task.
                    other = data[(pos^1)*3+1]['audit']
                    v.require(other['reply']['session']==identity['session']
                              and other['reply']['task']!=identity['task']
                              and other['reply']['version']==identity['version'],
                              'unmatched pair')
                    audit = dict(audit,reply=other['reply'],request=other['request'])
                args = (part,f['source'],f['worker'],audit,tick)
                replay = raw.observe(*args)
                after = refined.update(*args)
                if mode=='original' or part==1:
                    v.require(all(replay[k]==f['pred'][k] for k in replay),'online output differs')
                    v.require(after['hypothesis']==replay['phases']['history'],'hypothesis differs')
                else:
                    v.require(replay==uncertain() and after['scope']=='unverified',
                              'lost history led to a supported decision')
                answers.append(after)
            stored[mode] = answers

        y = actions[-1]['truth']['phase']
        history = []
        for part,f in enumerate(actions,1):
            grant = f['source']['reply']['grant']
            key, value = (f['audit']['reply'][name] for name in ('key','value'))
            history.append((grant,key,value))
            groups[str(part)][tuple(history)][y] += 1
        # Treat random row names as interchangeable in this additional retrospective audit.
        names = {}
        def rename(n):
            return names.setdefault(n,len(names))
        collapsed[tuple((rename(g),rename(k-11),rename(b-21)) for g,k,b in history)][y] += 1
        latest = actions[2]
        same = [key,value] == v.PAGE[grant]
        for mode,answers in stored.items():
            summary = aggregate[mode]
            for part,result in enumerate(answers,1):
                outcome(summary['steps'][str(part)],result['phases'],y)
            result = answers[-1]
            outcome(summary['roles'][y],result['phases'],y)
            scope = summary['scope']
            scope[result['scope']] += 1
            allow = result['row_matches']
            scope['mismatch_admitted'] += int(allow and not same)
            scope['matched_withheld'] += int(same and not allow)
            if mode=='original':
                v.require(allow==same and allow==(latest['final']['current']['hit'] is not None),
                          'row condition does not match recipient')
                paired['decisions_matching_current'] += 1
                history_sent = latest['final']['history']['hit'] is not None
                paired['history_only'] += int(history_sent and not allow)
                paired['history_only_ordinary'] += int(history_sent and not allow and y=='q0')
                paired['history_only_outside'] += int(history_sent and not allow and not same)
                paired['row_only'] += int(allow and not history_sent)
                paired['additional_goal_allowed'] += int(allow and y!='q0')
                paired['prior_ambiguity_resolved'] += int(
                    len(latest['pred']['phases']['cautious'])>1 and result['phases']==[y])
    return dict(index=v.INDEX, fault_comparisons=aggregate,
                by_step={i:ceilings(c) for i,c in groups.items()},
                normalized_final=ceilings(collapsed), paired=paired,
                caveat='Retrospective lab replay only. No live timing for the new rule. Matching a row does not establish a safe purpose.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    result = report()
    if parser.parse_args().verify:
        v.require(result==json.loads((HERE/'revision_limits.json').read_bytes()),'changed revision results')
        print('OK 5832 archived decisions, 3 paired software faults, 3 prefix ceilings')
    else:
        print(json.dumps(result,indent=2,sort_keys=True))
