"""Passive archive replay, before any use of true phase labels in the scorer."""
from collections import Counter, defaultdict
from functools import lru_cache
from itertools import islice
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture467c import tasks, sources, require, commit, seal_digest, load
from phase_pending467b import build, Pending
from phase_handoff469 import Machine, catalogue

RULES = ('intact','new','last3','foreign','two','lost')
CHANNELS = ('full','fifth','none')
STEPS = (0,1,2,4,8)


def validate(root, table):
    checked = 0
    for i, row in enumerate(catalogue(root)):
        for op,(mask,dests) in row.items():
            smaller,links = table.rows[table.blocks[i]][op]
            require(smaller==mask and links=={k:table.blocks[v] for k,v in dests.items()})
            checked += len(dests)+1  # includes the default transition to root
    require(table.blocks[0]==0)
    return checked


def sessions(smoke):
    if smoke:
        for i in range(2):
            line = [(j,o,200) for o in 'GOOCCHJRHJR' for j in (0,1)]
            yield ('tech',i),line,[0]*len(line),None
        return
    yield from islice(tasks(False),216)


def replayer(table, root):
    @lru_cache(maxsize=16384)
    def step(state,op,code):
        lane = table.start(state)
        mask = lane.begin(op)
        lane.finish(code)
        return lane.export(),mask

    @lru_cache(maxsize=32768)
    def trace(states,piece):
        masks = []
        first_unique = None
        for offset,(op,code) in enumerate(piece):
            states,mask = step(states,op,code)
            masks.append(mask)
            if first_unique is None and len(states)==1:
                first_unique = offset+1
        return bytes(masks),first_unique or 0

    def replay(rows, channel):
        histories = [[],[]]
        lanes = [Pending(root),Pending(root)]
        previous = [(0,), (0,)]
        situations = []
        actual = []
        for j,(i,o,k) in enumerate(rows):
            line = histories[i]
            n = len(line)
            code = None if channel=='none' or channel=='fifth' and n%5==0 else k
            starts = previous[i],previous[1-i]
            token,m = lanes[i].begin(o)
            dest,check = step(starts[0],o,code)
            require(m==check)
            lanes[i].finish(token,code)
            previous[i] = dest
            situations.append((i,n,*starts))
            line.append((o,code,j))
            actual.append(m)

        reports = []
        for i,n,old,other in situations:
            line = histories[i]
            piece = tuple((o,k) for o,k,_ in line[n:n+9])
            start = (0,)
            for o,k,_ in line[max(0,n-3):n]:
                start,_ = step(start,o,k)
            choices = (old,(0,),start,other,tuple(sorted(set(old+other))),None)
            estimates = tuple(trace(s,piece) for s in choices)
            for t,(_,_,j) in enumerate(line[n:n+9]):
                m = estimates[0][0][t]
                require(m==actual[j] and all(m & estimates[a][0][t]==m for a in (4,5)))
                require((estimates[3][0][t]|m)==estimates[4][0][t])
            reports.append(estimates)
        return reports, histories, situations


    return replay


def digest(rows):
    # All masks are 1..63. Each trace starts with its length and first
    # recovery time, followed by up to nine masks.
    from hashlib import sha256
    h = sha256()
    for traces in rows:
        for masks, recovery in traces:
            h.update(bytes((len(masks),recovery)))
            h.update(masks)
    return h.hexdigest()


def capture(smoke):
    root, n = build([line for _,line in sources()])
    table = Machine(root)
    meta = dict(states=n, sizes=table.sizes, checks=validate(root,table),
                rules=list(RULES),steps=list(STEPS),channels=list(CHANNELS))
    replay = replayer(table,root)
    pins,records = [],[]
    for key,rows,labels,_ in sessions(smoke):
        result = []
        for channel in CHANNELS:
            reports, histories, situations = replay(rows,channel)
            # Retain trace masks, affiliations and order in RAM for matching.
            result.append((reports,histories,situations))
        pins.append(seal_digest((key,rows,labels,[digest(x[0]) for x in result])))
        records.append(result)
    return records,pins,meta

def score(records,pins,smoke):
    counts, recovered = defaultdict(Counter),defaultdict(Counter)
    nlines = 0
    for (key,rows,labels,_),rec,pin in zip(sessions(smoke),records,pins,strict=True):
        require(pin == seal_digest((key,rows,labels,[digest(x[0]) for x in rec])))
        nlines += len(set(i for i,_,_ in rows))
        for channel,(reports,histories,situations) in zip(CHANNELS,rec,strict=True):
            for j,(i,n,_,_) in enumerate(situations):
                line = histories[i]
                q = labels[j]
                require(line[n][2]==j)
                change = n and labels[line[n-1][2]]!=q
                for rule,(trace,collapse) in zip(RULES,reports[j],strict=True):
                    prefix = channel+'/'+rule+'/'
                    if rule in ('two','lost'):
                        recov = recovered[prefix+'all']
                        recov['n'] += 1
                        if collapse:
                            recov['step'+str(collapse)] += 1
                        elif len(trace)==9:
                            recov['unresolved'] += 1
                        else:
                            recov['censored'] += 1
                    m = trace[0]
                    target = 1<<q
                    h,e = int(m==target), int(not m & target)
                    first = counts[prefix+'q'+str(q)]
                    first['n'] += 1
                    first['h'] += h
                    first['e'] += e
                    first['same'] += int(m==reports[j][0][0][0])
                    if change:
                        first['transitions'] += 1
                        first['th'] += h
                        first['te'] += e
                    if rows[j][1]=='R':
                        first['reads'] += 1
                        first['held'] += int(m==32)
                    if n+9<=len(line):
                        for t in STEPS:
                            x = counts[prefix+'offset'+str(t)]
                            correct = 1<<labels[line[n+t][2]]
                            x['n'] += 1
                            x['h'] += int(trace[t]==correct)
                            x['e'] += int(not trace[t] & correct)
                            x['same'] += int(trace[t]==reports[j][0][0][t])
    return dict(lines=nlines, by=counts, recovery=recovered)


def audit(d,smoke=False):
    for k,x in d['by'].items():
        require(0<=x['h']+x['e']<=x['n'] and x['same']<=x['n'])
        require(x.get('th',0)+x.get('te',0)<=x.get('transitions',0))
        if '/intact/' in k:
            require(x['same']==x['n'])
    for k,x in d['recovery'].items():
        require(x['n']*2==sum(x.values()))
    if not smoke:
        require(d['lines']==396 and len(d['by'])==len(CHANNELS)*len(RULES)*(6+len(STEPS)))
        for ch in CHANNELS:
            for rule in RULES:
                prefix = ch+'/'+rule+'/'
                whole = sum((Counter(d['by'][prefix+'q'+str(q)]) for q in range(6)),Counter())
                require(whole['n']==168686 and whole['reads']==7619)
                for t in STEPS:
                    require(d['by'][prefix+'offset'+str(t)]['n']==168686-396*8)


def main():
    require(sys.argv[1:] in (['--audit'],['--collect'],['--smoke'],['--verify']))
    result = HERE/'results469.json'
    mode = sys.argv[1]
    create, smoke = mode == '--collect', mode == '--smoke'
    if mode=='--audit':
        saved = load(result.name)
        require(saved['seal']==load('seal469.json'))
        audit(saved)
        return
    if create:
        require(not result.exists() and not (HERE/'seal469.json').exists())
    records,pins,meta = capture(smoke)
    seal = {}
    if not smoke:
        seal = commit(pins, meta, 'seal469.json') if create else load('seal469.json')
        require(seal['blocks']==len(pins)==216 and seal['observations']==seal_digest(pins))
        require(all(seal[k]==v for k,v in meta.items()))
    doc = dict(seal=seal,**score(records,pins,smoke))
    audit(doc,smoke)
    if smoke:
        print('technical traces passed')
        return
    if create:
        with result.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==load(result.name))
    print('All logical estimates match.')


if __name__ == '__main__':
    main()
