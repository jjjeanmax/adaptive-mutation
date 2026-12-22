"""Additional shadow replay. Keep the missing record missing, bound what it could have shown."""
from collections import Counter, defaultdict
from itertools import permutations
from pathlib import Path
import argparse
import json
import sys

if __package__:
    from . import verify_revision as v
else:
    import verify_revision as v

sys.path.insert(0,str(v.ROOT.parents[2]))
from workflow_phase_review.task_revision import BOUND, PHASES, TTL, identifier, integer, read


def histories():
    """Unlabelled protocol behaviours with known semantics. No archive or frequency data."""
    schedules = list(permutations(range(3))) + [(i,)*3 for i in range(3)]
    for grants in schedules:
        same = tuple((g,g,g) for g in grants)
        yield same, PHASES
        for axis, goal in enumerate(('q3','q5'),1):
            for mode, roles in (('stale',('q0',)),('fixed',('q0',goal)),('late',(goal,))):
                rows = [list(t) for t in same]
                for i in (1,2):
                    if mode=='late' and i<2:
                        continue
                    rows[i][axis] = grants[i-1] if mode=='stale' else grants[0]
                yield tuple(map(tuple,rows)), roles


PATHS = tuple(histories())


class PartialObserver:
    """One bounded instance per operation. An unreadable cut creates a hole at that position."""
    def __init__(self, identity):
        self.identity = tuple(identity.get(k) for k in BOUND)
        self.accepted = []
        self.last = -1
        self.part = 0
        self.broken = False
        self.used = set()

    def update(self, part, source, worker, audit, tick):
        unknown = dict(scope='unverified',phases=list(PHASES))
        if (self.broken or not integer(tick) or tick<=self.last or not integer(part)
                or part!=self.part+1 or part>3):
            self.broken = True
            return unknown
        previous = self.last
        self.part, self.last = part,tick
        if not valid_identity(self.identity):
            return unknown
        try:
            event = read(self.identity,part,(source,worker,audit),tick)
        except (KeyError,AttributeError,TypeError,ValueError):
            event = None
        if event is None or event.start<previous or event.nonces & self.used:
            return unknown
        self.used.update(event.nonces)
        self.accepted.append(event)
        known = [cut for cut in self.accepted if tick-cut.oldest<TTL]
        options = set()
        for path,labels in PATHS:
            if all(path[cut.part-1]==cut.triple for cut in known):
                options.update(labels)
        if not options:
            # Do not silently relax the model or pick a convenient incomplete subset.
            self.broken = True
            return unknown
        g,k,b = event.triple
        return dict(scope='current' if g==k==b else 'outside', phases=[p for p in PHASES if p in options])


def valid_identity(identity):
    session, task, version, operation = identity
    return (all(identifier(k) for k in (session,task,operation))
            and len({session,task,operation})==3 and integer(version) and version>0)


def enumerate_budget(histogram):
    """Independent enumeration for the 45 observed groups. No import of the optimiser."""
    base = Counter()
    choices = []
    skipped = 0
    limits = {p:sum(c[p] for c in histogram.values())//20 for p in PHASES}
    for c in histogram.values():
        if len(c)==1:
            base.update(c)
            continue
        take = [p for p in c if all(c[r]<=limits[r] for r in PHASES if r!=p)]
        if not take:
            skipped += 1
            continue
        v.require(len(take)==1,'new archive requires a general enumeration')
        p, = take
        choices.append((p,c[p],dict((r,c[r]) for r in PHASES if r!=p)))
    seen = admissible = 0
    best = -1
    def visit(i,hits,spent):
        nonlocal admissible, best, optimum, seen
        if i==len(choices):
            seen += 1
            if all(spent[r]<=limits[r] for r in PHASES):
                admissible += 1
                n = sum(hits.values())
                if n>best:
                    best = n
                    optimum = dict(correct=dict(hits),exclusions=dict(spent))
            return
        visit(i+1,hits,spent)
        p,correct,errors = choices[i]
        hits[p] += correct
        spent.update(errors)
        visit(i+1,hits,spent)
        hits[p] -= correct
        spent.subtract(errors)

    optimum = None
    visit(0,base,Counter(dict.fromkeys(PHASES,0)))
    return dict(groups=len(histogram), forced_ambiguous=skipped, optional=len(choices),
                enumerated=seen, admissible=admissible, most_total=best, one_optimum=optimum)


def report():
    data = v.frames()
    modes = ('full','no_first','no_second','second_at_cut','foreign_second','no_third','last_only')
    tables = {mode:defaultdict(Counter) for mode in modes}
    groups = defaultdict(Counter)
    predictions = []
    for pos in range(v.N):
        start = pos*3
        identity = data[start]['pred']
        results = {}
        for mode in modes:
            ob = PartialObserver(identity)
            answers = []
            for part in (1,2,3):
                frame = data[start+part-1]
                audit = frame['audit']
                tick = frame['pred']['tick_ns']
                if ((mode=='no_first' and part==1) or (mode=='no_second' and part==2)
                        or (mode=='no_third' and part==3) or (mode=='last_only' and part<3)):
                    audit = None
                if part==2 and mode=='second_at_cut':
                    audit = dict(audit,arrived_ns=tick)
                if part==2 and mode=='foreign_second':
                    other = data[(pos^1)*3+1]['audit']
                    audit = dict(audit,request=other['request'],reply=other['reply'])
                answers.append(ob.update(part,frame['source'],frame['worker'],audit,tick))
            results[mode] = answers
        predictions.append(results)

    for pos, classified in enumerate(predictions):
        triple = data[3*pos:3*pos+3]
        final = triple[-1]
        y = final['truth']['phase']
        trace = tuple((f['source']['reply']['grant'], f['audit']['reply']['key'],
                       f['audit']['reply']['value']) for f in triple)
        groups[trace][y] += 1
        for mode,answers in classified.items():
            result = answers[-1]
            phases = result['phases']
            for counter in (tables[mode]['all'],tables[mode][y]):
                counter['cases'] += 1
                counter['correct'] += int([y]==phases)
                counter['ambiguous'] += int(len(phases)>1)
                counter['excluded'] += int(y not in phases)
                counter[result['scope']] += 1
                counter['outside_allowed'] += int(result['scope']=='current'
                                                 and final['final']['current']['hit'] is None)
                counter['unverified_at_second'] += int(answers[1]['scope']=='unverified')
            v.require(y in phases and set(classified['full'][-1]['phases']) <= set(phases),
                      'removing evidence cannot narrow the result')
    return dict(archive=v.INDEX, conditions=tables, independent_ceiling=enumerate_budget(groups),
                scope='Offline replay. No new delivery, time estimate or independently labelled incident.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verify',action='store_true')
    result = report()
    if parser.parse_args().verify:
        v.require(result==json.loads(Path(__file__).with_suffix('.json').read_bytes()),'replay differs')
        print('OK 7 observation conditions and independent enumeration')
    else:
        print(json.dumps(result,sort_keys=True,indent=2))
