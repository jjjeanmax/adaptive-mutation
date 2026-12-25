"""Only after locking the joined predictions: check the phase at each direct response."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import measure135b as j
import score135 as s
from prepare135 import check, save
from phase_request_joint import UNKNOWN

CHANGE = 50_000_000*s.UNIT


def limit(name, cut, values, end):
    # Fallback relies on the local signal only when ordinary was unknown.
    if name=='local' or (name=='fallback' and values[j.COLUMNS.index('ordinary')]==UNKNOWN):
        return end
    return min(end,cut*s.UNIT+s.DUE) if cut is not None else end


def both(a,b):
    if 'wrong' in (a,b):
        return 'wrong'
    if 'lost' in (a,b):
        return 'lost'
    if 'uncertain' in (a,b):
        return 'uncertain'
    if 'at_client' in s.tag(a) & s.tag(b):
        return 'early_plus1' if a==b=='early_plus1' else 'early'
    return 'late'


class Counts:
    def __init__(self):
        self.by_class = defaultdict(Counter)
        self.by_age = defaultdict(Counter)
        self.transitions = defaultdict(Counter)
        self.pairs = defaultdict(Counter)
        self.population = Counter()
        self.by_run = []
        self.totals = defaultdict(Counter)

    def add(self,r,output):
        labels,ends,intervals = s.truth(r)
        starts = list(s.clock(e['time_s']) for e in r['truth'])
        profile = r['profile']
        results = {}
        counts = defaultdict(Counter)
        self.population.update(direct=len(labels),received=len(output),runs=1)
        for i,(actor,q) in labels.items():
            at = s.clock(r['events'][i]['received_s'])
            seg = intervals[i]
            window = 'onset' if seg and at-starts[seg]<CHANGE else 'rest'
            end,client = ends[i]
            free,cut,line,values = output.get(i,(None,None,None,None))
            if values is not None:
                check(free>at and (cut is None or cut*s.UNIT<at))
            else:
                self.population['lost'] += 1
            if actor is not None:
                a = s.score_one(actor,2,None if line is None else (line,0),free,end,client)
                self.by_class['line/'+profile+'/'+str(actor)][a] += 1
                counts['line'][a] += 1
            else:
                self.population['unknown_reference'] += 1
            results[i] = {}
            for k,name in enumerate(j.COLUMNS):
                y = None if values is None else (values[k],0)
                due = end if values is None else limit(name,cut,values,end)
                b = s.score_one(q,6,y,free,due,client)
                self.by_class[name+'/'+profile+'/'+str(q)][b] += 1
                self.by_age[name+'/'+window][b] += 1
                if seg and name=='ordinary':
                    old = r['truth'][seg-1]['state']
                    group = self.transitions[f'{window}/{old}/{q}']
                    group['n'] += 1
                    if b=='wrong':
                        group['wrong'] += 1
                        group['previous'] += int(y[0]==old)
                        group['cut_before'] += int(cut*s.UNIT<starts[seg])
                        group['both'] += int(y[0]==old and cut*s.UNIT<starts[seg])
                counts[name][b] += 1
                if actor is not None:
                    joint = both(a,b)
                    counts[name+'_joint'][joint] += 1
                    results[i][name] = (a,b,joint)
        for key,pairs in s.matches(r,labels,intervals).items():
            for i,k in pairs:
                for name in j.COLUMNS:
                    for axis,x,y in zip(('line','phase','joint'),results[i][name],results[k][name],strict=True):
                        self.pairs[name+'/'+key+'/'+axis][both(x,y)] += 1
        self.by_run.append(dict(profile=profile,results=counts))
        for name,c in counts.items():
            self.totals[name].update(c)

    def summary(self):
        p = self.population
        check(p['direct']==170636 and p['runs']==216 and p['unknown_reference']==1950)
        gates = {k:s.gates(v) for k,v in self.by_class.items()}
        passes = {}
        stats = {k:s.gates(v) for k,v in self.pairs.items()}
        for name in (*j.COLUMNS,'line'):
            split = [r for k,r in gates.items() if k.startswith(name+'/')]
            check(len(split)==(6 if name=='line' else 18))
            passes[name] = sum(v['pass_return'] for v in split)
            check(sum(r['n'] for r in split)==self.totals[name].total())
            if name=='line':
                continue
            check(self.totals[name].total()==p['direct'])
            check(self.totals[name+'_joint'].total()==p['direct']-p['unknown_reference'])
            check(self.by_age[name+'/onset']+self.by_age[name+'/rest']==self.totals[name])
            for k,n in zip(s.PAIR_TYPES,[26,7,25,8],strict=True):
                check(stats[name+'/'+k+'/joint']['n']==n)
        gains = [stats['ordinary/'+k+'/joint']['by_return']-stats['local/'+k+'/joint']['by_return']
                 for k in s.PAIR_TYPES]
        return dict(population=p,totals=self.totals,classes=self.by_class,gates=gates,passed=passes,
                    pairs=self.pairs,age=self.by_age,runs=self.by_run,gains=gains,
                    accepted=passes['line']==6 and passes['ordinary']==18 and min(gains)>0)


def run(folder,channel,flags,add_transitions=False):
    records = j.partition(folder,'r06')
    signal,frames = j.sources(folder,channel)
    for local in ('clean',channel):
        rng = j.rng_for(local)
        pin,taps = j.link(local)
        name = j.name(channel,local)
        seal,stored = j.sealed(name+'_trace','pins135b')
        check(stored['meta']==j.metadata(signal,pin,channel,local))
        tally = Counts()
        for r,entry,series,saved in zip(records,taps,frames,stored['runs'],strict=True):
            sig,_,answers = j.combine(j.tap(r,entry,local,rng),series,j.m.unpack(saved[1]))
            check(sig==saved[0])
            tally.add(r,answers)
        results = tally.summary()
        results.update(tape=seal,local=local,channel=channel)
        save(name+'_result',results,flags)
        diagnostic = dict(tape=seal,counts=tally.transitions)
        save(name+'_transitions',diagnostic,['--write'] if add_transitions else flags)
        print(results['passed'],results['gains'],results['accepted'],flush=True)


if __name__ == '__main__':
    folder,*flags = sys.argv[1:]
    add_transitions = flags==['--transitions']
    if add_transitions:
        flags = []
    check(flags in ([],['--write']))
    for channel in j.STREAM:
        run(Path(folder),channel,flags,add_transitions)
