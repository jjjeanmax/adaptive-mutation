"""435C. Conditional value of a split technical and task-continuity reply.

No network, wall clock, role or time feature. Only a fresh ingress key can
prompt one question. Ground truth is attached after freezing all forecasts.
"""
from collections import Counter, defaultdict
from functools import reduce
from operator import or_
from pathlib import Path
import json
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture434b import (CODES, MASK, fit, read_archive, ARCHIVE, digest, commit,
                         operation, hide_code, next_keys, reference, safe, require,
                         ARMS, Predictor)

POLICIES = ('none','every','link','ask','first','alternate','later')
FIELDS = ('n','hit','excluded','uncertain','asked','lost','used_here',
          'rescued','new_exclusion','essential','essential_hit')


def emitted(table, op, candidates):
    return reduce(or_,(table.get((history,op),MASK) for history,_,_ in candidates))


class Select:
    """Track anonymous alternatives. A technical link need not preserve work."""
    def __init__(self,table,policy):
        require(policy in POLICIES)
        self.table = table
        self.policy = policy
        self.worlds = {()}
        self.seen = set()
        self.requests = 0
        self.pending = None

    def issue(self,key,op,reply):
        require(self.pending is None and key is not None)
        fresh = key not in self.seen
        candidates = set()
        for state in self.worlds:
            for j,(alias,prior,history) in enumerate(state):
                rest = state[:j]+state[j+1:]
                if alias==key:
                    candidates.add((history,rest,None))
                elif fresh and alias is None:
                    candidates.add((history,rest,(prior,True)))
                    candidates.add(((),rest,(prior,False)))
            if fresh and len(state)<2:
                candidates.add(((),state,(None,False)))
        require(candidates)
        self.seen.add(key)
        masks = {self.table.get((h,op),MASK) for h,_,_ in candidates}
        initial = reduce(or_,masks)
        ask = (fresh and self.policy!='none' and
               (self.policy=='every' or len(masks)>1))
        lost = used = False
        if ask:
            self.requests += 1
            lost = ((self.policy=='first' and self.requests==1) or
                    (self.policy=='alternate' and self.requests%2==0))
            if not lost:
                # The only question is about this just-seen key.
                where,continues = reply(key)
                candidates = {(h,r,s) for h,r,s in candidates
                              if s[0]==where and (self.policy=='link' or s[1]==continues)}
                require(candidates)
                used = self.policy!='later'
        self.pending = key,op,candidates
        return (emitted(self.table,op,candidates) if used else initial,
                int(ask),int(lost),int(used))

    def finish(self,code):
        key,op,candidates = self.pending
        # A late reply is applied only to the succeeding prefix. No revision
        # to an already issued answer is possible.
        self.worlds = {rest+((alias,key if alias is None else None,(*h[-2:],(op,code))),)
                       for h,rest,_ in candidates for alias in next_keys(key,op,code,None)}
        self.pending = None


def replay(model,rec):
    rows = {k:[] for k in CODES}
    incoming = {}
    def reply(key):
        prior = incoming.get(key)
        # Task continuity is an IDEAL assumption for these archive calls.
        # Only the previous server key comes from the record.
        return prior,prior is not None
    methods = {k:[Select(model.table,p) for p in POLICIES] for k in CODES}
    for i,x in enumerate(rec['q']):
        key,op = x[8],operation(x[1])
        for k,runs in methods.items():
            rows[k].append(tuple(m.issue(key,op,reply) for m in runs))
        for k,runs in methods.items():
            for m in runs:
                m.finish(None if hide_code(i,k) else x[6])
        if key!=x[9]:
            require(x[9] not in incoming)
            incoming[x[9]] = key
    return rows


def mini():
    table = {((),'O'):1,((),'C'):1,((('O',200),),'C'):8,
             ((),'D'):1,((('O',200),),'D'):1,
             ((('O',200),('C',200)),'C'):8,((('C',200),),'C'):1}
    counts = Counter()
    for continuity in (True,False):
        for p in POLICIES:
            m = Select(table,p)
            seen = []
            def lookup(k):
                seen.append(k)
                return (None,False) if k=='a' else ('a',continuity)
            require(m.issue('a','O',lookup)[0]==1)
            m.finish(200)
            first,asked,_,used = m.issue('b','C',lookup)
            m.finish(200)
            second = m.issue('b','C',lookup)[0]
            m.finish(200)
            expected = 8 if continuity else 1
            require(first==(expected if used and p!='link' else 9))
            require(second==(expected if p in ('every','ask','alternate','later') else 9))
            require(asked==(p!='none'))
            require(len(seen)==int(p=='every')+int(p not in ('none','first')))
            counts['chains'] += 1
    m = Select(table,'ask')
    def forbid(_):
        raise AssertionError('unnecessary question')
    m.issue('a','O',forbid)
    m.finish(200)
    require(m.issue('b','D',forbid)==(1,0,0,0))
    counts['same_mask'] += 1
    # Two distinct rotations. Alternating loss must not reuse a past reply.
    m = Select(table,'alternate')
    for a,b,expected in (('a','b',(8,1,0,1)),('x','y',(9,1,1,0))):
        m.issue(a,'O',forbid)
        m.finish(200)
        require(m.issue(b,'C',lambda _:(a,True))==expected)
        m.finish(200)
    counts['alternation'] += 1
    return dict(counts)


def review(raw,frozen,model,codes,prior):
    groups = {r:defaultdict(lambda:[[0]*len(FIELDS) for _ in POLICIES]) for r in ARMS}
    checks = Counter()
    for rec,record in zip(raw,frozen,strict=True):
        whole,missing = Predictor(model),Predictor(model)
        last,seen = {},set()
        for i,(x,rows,labels) in enumerate(zip(rec['q'],record[codes],reference(rec),strict=True)):
            lane,tied,_,_,disputed = labels
            key,op = x[8],operation(x[1])
            no,full = rows[0][0],rows[1][0]
            require(no==missing.issue(key,op)[2] and full==whole.issue(key,op)[2])
            code = None if hide_code(i,codes) else x[6]
            missing.finish(code,None)
            whole.finish(code,x[9])
            require(all(no&v[0]==v[0] and full&v[0]==full for v in rows))
            fresh = key not in seen
            seen.add(key)
            cold = model.table.get(((),op),MASK)
            # Even with all prior answers, the current successor might be a
            # reset. If it is, the cold forecast is still possible.
            essential = fresh and full!=MASK and cold!=full
            if essential:
                require(all(used or mask&cold==cold for mask,ask,lost,used in rows))
            checks['fresh'] += int(fresh)
            checks['needed_for_exact'] += int(essential)
            previous = last.get(lane)
            pair = x[4],x[5]
            successor = previous is not None and previous[1]
            last[lane] = pair,x[8]!=x[9]
            for j,axis in enumerate(ARMS):
                q = pair[j]
                truth = 1<<q
                tags = ['all','q'+str(q),'routine' if lane=='legit' else 'participant']
                if successor:
                    tags.append('successor')
                if previous and q!=previous[0][j]:
                    tags += ['switch','to_q'+str(q)]
                    if not disputed and previous[0][0]==previous[0][1]:
                        tags.append('agreed')
                for t,(mask,asked,lost,used) in enumerate(rows):
                    right = int(mask==truth)
                    ex = int(not mask&truth)
                    v = (1,right,ex,1-right-ex,asked,lost,used,
                         int(right and no!=truth),int(ex and no&truth!=0),
                         int(essential),int(essential and full==truth))
                    for tag in tags:
                        dst = groups[axis][tag][t]
                        for index,n in enumerate(v):
                            dst[index] += n
    lower,passed = {},{}
    for axis,book in groups.items():
        for label,base in [('none',0),('full',1)]:
            old = prior['results'][codes+'/'+label]['groups'][axis]
            for tag in book:
                if tag=='participant':
                    expected = [x-y for x,y in zip(old['all'][2][:4],old['routine'][2][:4])]
                elif tag=='successor' and label=='full':
                    # 434B groups only successors of *hidden* changes. With
                    # full links none are hidden. The per-call check against
                    # whole.issue above includes these 1,149 calls.
                    require(tag not in old and book[tag][base][0]==1149)
                    continue
                else:
                    expected = old[tag][2][:4]
                require(book[tag][base][:4]==expected)
        lower[axis] = {}
        passed[axis] = {}
        for tag in book:
            n,ok,ex,*_ = book[tag][1]
            floor = max(0,(4*n+4)//5 - (ok-book[tag][1][-1]))
            # A lower bound on requests for enough correct singletons.
            # Perfect links may still fail the exclusion criterion.
            lower[axis][tag] = floor if 5*ok>=4*n else None
            passed[axis][tag] = []
            for method,row in zip(POLICIES,book[tag],strict=True):
                count,h,e,u,a,l,d,*_ = row
                require(n==count==h+e+u and h<=ok and e<=ex and d+l<=a<=n)
                if h*5>=4*n:
                    require(d>=floor)
                    if 20*e<=n:
                        passed[axis][tag].append(method)
        for tag,prefix in [('all',''),('switch','to_')]:
            for t in range(len(POLICIES)):
                require([sum(book[prefix+'q'+str(q)][t][k] for q in range(6))
                         for k in range(len(FIELDS))]==book[tag][t])
        # 20 roots and 1,149 observed successors. The last unused rotation
        # never enters an issue and cannot trigger a request.
        require(book['all'][1][4]==checks['fresh']==1169)
        floors = [tuple(lower[axis][pr+'q'+str(q)] for pr in ('','to_')) for q in range(6)]
        lower[axis]['pooled_six_with_entries'] = (
            sum(max(v) for v in floors) if all(None not in v for v in floors) else None)
    return dict(groups=groups,lower=lower,passed=passed,checks=checks)


def run(collect, recover=False):
    path,target = HERE/'seal435c.json',HERE/'results435c.json'
    if recover:
        require(path.is_file() and not target.exists())
    if collect:
        require(not path.exists() and not target.exists())
    model = fit()
    raw = read_archive()
    frozen = [replay(model,rec) for rec in raw]
    fingerprints = [digest(row) for row in frozen]
    prior = json.loads(safe(HERE/'seal434b.json').read_bytes())
    meta = dict(source=ARCHIVE, model=digest(sorted((repr(k),v) for k,v in model.table.items())),
                methods=list(POLICIES),codes=list(CODES),mini=mini())
    require(all(meta[k]==prior[k] for k in ('source','model','codes')))
    if collect:
        seal = commit(fingerprints,meta,path.name)
    else:
        seal = json.loads(safe(path).read_bytes())
        require(seal==dict(program=seal['program'],blocks=len(fingerprints),
                           observations=digest(fingerprints),**meta))
    old = json.loads(safe(HERE/'results434b.json').read_bytes())
    require(old['seal']==prior)
    results = {c:review(raw,frozen,model,c,old) for c in CODES}
    require([digest(row) for row in frozen]==fingerprints)
    doc = dict(seal=seal,fields=list(FIELDS),results=results)
    if collect or recover:
        with target.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,separators=(',',':'))
            f.write('\n')
    require(doc==json.loads(safe(target).read_bytes()))
    for codes,row in results.items():
        print(codes,[(v[1],v[2],v[4],v[5]) for v in row['groups']['order']['all']])


if __name__=='__main__':
    require(sys.argv[1:] in (['--collect'],['--verify'],['--mini'],['--recover']))
    if sys.argv[1]=='--mini':
        print(mini())
    else:
        run(sys.argv[1]=='--collect',sys.argv[1]=='--recover')
