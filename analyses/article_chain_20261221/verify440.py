"""440A: verify aggregate identities and compare to unmerged synthetic paths.

No training, archive, replay of the actual experiment, or output file.
Run with python -I -B verify440.py from the analysis directory.
"""
from itertools import product
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import capture440 as cap
from phase_short_memory424 import ShortMemory
from score440 import bounds, render


def check(ok, *why):
    if not ok:
        raise ValueError(why)


def read(name):
    return json.loads((HERE/name).read_bytes())


ARMS = ('bound','union')
FIELDS = ('n','available','bound','union','miss_bound','miss_union',
          'margin_bound','margin_union','safety_bound','safety_union')
Q = tuple('q'+str(i) for i in range(6))
FIRST = tuple('first_'+q for q in Q)
LABELS = ('all','routine','unresolved')+Q+FIRST


def aggregates():
    doc, seal = read('results440.json'), read('seal440.json')
    old, side = read('results438b.json'), read('side440.json')
    sources = ('r04','r05','r06')
    check(doc['seal']==seal and seal['blocks']==276 and seal['calls']==204786,'seal')
    check(set(doc)==set(sources)|{'total','seal'} and seal['peak']>0,'shape')
    check(seal['modes']==['full','loss'] and seal['arms']==list(ARMS),'methods')
    check(sum(v['records'] for v in side['records'].values())==seal['blocks'],'records')
    for src in sources+('total',):
        check(set(doc[src])=={'full','loss'},src)
        for mode,groups in doc[src].items():
            check(set(groups)==set(LABELS),src,mode)
            ref = old['groups'][src][mode]
            missing = (sum(old['unresolved'].values()) if src=='total'
                       else old['unresolved'][src])
            n = seal['calls'] if src=='total' else side['records'][src]['calls']
            check(groups['all']['n'][0]==n==ref['all']['agree']['n']+missing,src)
            check(groups['unresolved']['n'][0]==missing,src)
            check(groups['routine']['n'][0]==ref['routine']['agree']['n']+missing//2,src)
            check(sum(groups[k]['n'][0] for k in Q)==n,src)
            for tag,g in groups.items():
                check(set(g)==set(FIELDS),src,mode,tag)
                for key,(a,b) in g.items():
                    check(type(a) is type(b) is int and a<=b,src,tag,key)
                    if src=='total':
                        check([a,b]==[sum(doc[r][mode][tag][key][j] for r in sources)
                                      for j in (0,1)],mode,tag,key)
                # Constant on this archive, not assumed in the synthetic tests.
                total, available = g['n'][0],g['available'][0]
                check(g['n']==[total]*2 and g['available']==[available]*2,src,tag)
                check(0<=available<=total,src,tag)
                if tag in FIRST:
                    prior = ref['actual_'+tag[6:]]['agree']
                    check((total,available)==(prior['n'],prior['available']),src,tag)
                else:
                    check(available==total,src,tag)
                for i in (0,1):
                    for suffix in ('','miss_'):
                        check(0<=g[suffix+'union'][i]<=g[suffix+'bound'][i]<=available,tag)
                    for arm in ARMS:
                        h,e = g[arm][i],g['miss_'+arm][1-i]
                        check(h+e<=available and g['margin_'+arm][i]==5*h-4*total
                              and g['safety_'+arm][i]==total-20*e,src,tag,arm)
            if src=='total':
                for i,q in enumerate(Q):
                    extra = groups[q]['n'][0]-ref[q]['agree']['n']
                    check(2*extra==side['unresolved']['global_'+q]+(0 if i else missing),q)
                for k in FIELDS:
                    check(sum(groups[q][k][0] for q in Q)<=groups['all'][k][0]
                          <=groups['all'][k][1]<=sum(groups[q][k][1] for q in Q),k)
                check(groups['first_q0']['available']==[0,0],'agent inactivity')
                check(all(groups[k]['margin_bound'][0]>=0 and groups[k]['safety_bound'][0]>=0
                          for k in Q+FIRST[1:]+('routine',)),mode)
                check(groups['first_q4']['bound'][0]>=153,mode)
    return {m:doc['total'][m]['first_q4']['bound'] for m in seal['modes']}


# A direct call is (clock tick, operation, status), a return is (tick, lane, status).
# One tick lasts 1/1024 s so the deadline of 256 ticks is represented exactly.
ACTORS = ('legit','agent')
PATHS = {'H':'/handoff','O':'/session','G':'/','J':'/relay','X':'/other'}


def fixture(seq, truth, end):
    events,clients = [],[]
    for tick,key,code in seq:
        if isinstance(key,str):
            events.append(dict(received_s=tick/1024,source='http',target='registry' if key=='G'
                               else 'A',method='POST' if key in 'HOJ' else 'GET',
                               path=PATHS[key],status=code))
        else:
            clients.append(dict(time_s=tick/1024,actor=ACTORS[key],status=code))
    # Extra event shifts the direct event indices. It must not consume a mask position.
    events.insert(0,dict(received_s=.5/1024,source='http',target='peer'))
    return dict(events=events,clients=clients,observation_end_s=end/1024,
                truth=[dict(time_s=t/1024,state=q) for t,q in truth])


def enumerate_paths(seq):
    # No merging. Return codes are used only for admissibility at the end.
    assignments = []
    def visit(i,pending,path):
        if i==len(seq):
            if not pending:
                assignments.append(path)
            return
        _,key,code = seq[i]
        if isinstance(key,str):
            for lane in (0,1):
                if lane not in pending:
                    visit(i+1,{**pending,lane:code},path+(lane,))
        elif pending.get(key)==code:
            rest = pending.copy()
            del rest[key]
            visit(i+1,rest,path)
    visit(0,{},())
    check(assignments,'empty reference')
    return assignments


def brute(seq,truth,end,hidden,paths,table,frames):
    ambiguous = {i for i,owners in enumerate(zip(*paths,strict=True)) if len(set(owners))==2}
    # Unfold merged vertices and compare every complete ordered assignment,
    # including calls and returns past the evaluation cutoff.
    seen = [(0,())]
    for (_,op,_),(_,edges) in zip(seq,frames,strict=True):
        seen = [(dst,p if type(op) is int else p+(j,))
                for src,p in seen for v,j,dst in edges if v==src]
    check(sorted(p for _,p in seen)==sorted(paths),'paths')
    totals = []
    for path in paths:
        samples = {k:[] for k in LABELS}
        first = {i:None for i,(start,_) in enumerate(truth) if i and start<end}
        history = [[],[]]
        busy = {}
        index = 0
        vertex = 0
        for (t,op,code),(guesses,edges) in zip(seq,frames,strict=True):
            entry = vertex
            owner = op if type(op) is int else path[index]
            vertex, = [dst for src,j,dst in edges if src==entry and j==owner]
            if type(op) is int:
                check(not guesses,'answer issued on return')
                history[op].append(busy.pop(op))
                continue
            j = path[index]
            pred = [0 if lane in busy else table.get((tuple(history[lane][-3:]),op),63)
                    for lane in (0,1)]
            check(list(guesses[entry])==pred,'prediction deviates from visible prefix')
            busy[j] = op,None if index in hidden else code
            if t<end:
                z = max(i for i,(start,q) in enumerate(truth) if start<=t)
                q = truth[z][1] if j else 0
                item = (1<<q,pred[j],pred[0]|pred[1])
                samples['all'].append(item)
                samples[Q[q]].append(item)
                if index in ambiguous:
                    samples['unresolved'].append(item)
                if not j:
                    samples['routine'].append(item)
                elif z and first[z] is None and t-truth[z][0]<256:
                    first[z] = item
            index += 1
        for i,item in first.items():
            samples[FIRST[truth[i][1]]].append(item)
        result = {}
        for tag,items in samples.items():
            n = len(items)
            present = [v for v in items if v is not None]
            g = dict(n=n,available=len(present))
            for k,arm in enumerate(ARMS,1):
                right = sum(v[k]==v[0] for v in present)
                wrong = sum((v[k]&v[0])==0 for v in present)
                g.update({arm:right,'miss_'+arm:wrong,'margin_'+arm:5*right-4*n,
                          'safety_'+arm:n-20*wrong})
            result[tag] = g
        totals.append(result)
    return {tag:{k:[f(x[tag][k] for x in totals) for f in (min,max)] for k in FIELDS}
            for tag in LABELS}


def synthetic():
    # A lookup sensitive to the order and visibility of the last three codes.
    table = {((),op):mask for op,mask in zip('HOJG',(16,4,16,1))}
    for n in (1,2,3):
        for history in product(product('HOJG',(200,401,None)),repeat=n):
            for op in 'HOJG':
                v = sum((i+1)*(ord(p)+(s or 0)) for i,(p,s) in enumerate(history))
                table[history,op] = 1<<((v+ord(op))%6)
    b = cap.Branches(ShortMemory(3,table))
    count = tried = 0

    def compare(seq,truth,end,masks=False):
        nonlocal count,tried
        row = fixture(seq,truth,end)
        paths = enumerate_paths(seq)
        cases = []
        n = len(paths[0])
        for i,(t,index,e) in enumerate(cap.sequence(row)):
            x,k,code = seq[i]
            check(t==x/1024 and e['status']==code,'sequence')
            check((index is None and e['actor']==ACTORS[k]) if type(k) is int
                  else (index is not None and cap.c.operation(e)==k),'order')
        data,_ = cap.trace(row,b)
        cases.extend([(set(),data[0]),({i for i in range(n) if i%32<4},data[1])])
        if masks:
            for hide in product((False,True),repeat=n):
                alt,frames,call = cap.Alternatives(b),[],0
                for _,op,s in seq:
                    if type(op) is int:
                        frames.append(((),alt.returned(op,s)))
                    else:
                        frames.append((alt.issue(op),alt.registered(s,hide[call])))
                        call += 1
                cases.append(({i for i,v in enumerate(hide) if v},frames))
        for hidden,frames in cases:
            got = render(bounds(row,frames))
            expected = brute(seq,truth,end,hidden,paths,table,frames)
            for label in LABELS:
                check(got[label]==expected[label],seq,label,hidden,got[label],expected[label])
            count += 1
            tried += len(paths)
        return data

    # Competing owners at transition, reversed returns, earlier history truncated.
    for a,z,order in product((200,401),(200,401),(0,1)):
        seq = [(1,'O',200),(2,0,200),(3,'G',401),(4,1,401),
               (16,'H',a),(18,'G',z),(20,order,a),(22,1-order,z),
               (24,'J',200),(26,1,200)]
        compare(seq,[(0,0),(16,4),(25,1)],30,True)
    # First unresolved call may move across a transition or observation cut.
    # Includes the last possible tick, the deadline itself and a return in the tail.
    for t in (264,265,266,267,268):
        seq = [(t,'H',200),(t+2,'G',200),(290,1,200),(300,0,200)]
        for end in (t,t+1,291,310):
            compare(seq,[(0,0),(10,4),(268,3),(310,0)],end)
    # Multiple equivalent histories collapse. Repeated entries, absent calls and unknown key.
    seq = [(1,'H',200),(2,'G',200),(3,1,200),(4,0,200)]
    seq += [(t+i,k,200) for t in (5,9,13,17) for i,k in enumerate(('O','O',0,1))]
    seq += [(21,'X',200),(22,1,200)]
    compare(seq,[(0,0),(1,4),(3,5),(5,4),(9,0),(16,3),(18,1),(24,2)],30)
    # Reordering past four losses at 32, with simultaneous outstanding requests.
    seq = [(t+i,k,200) for t in range(1,63,2) for i,k in enumerate(('O',0))]
    seq += [(63,'H',401),(64,'G',200),(65,0,200),(66,1,401),(67,'J',200),(68,0,200)]
    compare(seq,[(0,0),(10,2),(63,4)],100)
    # Change current status, future returns, later operation, truth and cutoff.
    seq = [(1,'O',200),(2,1,200),(5,'H',200),(6,'G',401),(7,0,401),(8,1,200)]
    a = compare(seq,[(0,0),(5,4)],9)
    z = compare(seq[:2]+[(5,'H',401),(6,'X',200),(7,1,200),(8,0,401)],
                [(0,0),(4,5)],6)
    for x,y in zip(a,z,strict=True):
        check(x[:2]==y[:2] and x[2][0]==y[2][0],'prefix leakage')
    return count,tried


if __name__=='__main__':
    print('aggregate identities, first q4',aggregates())
    print('synthetic projections, unmerged paths checked',synthetic())
