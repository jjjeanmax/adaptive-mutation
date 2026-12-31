"""Post hoc identifiability diagnostic. No digests of individual histories in the output."""
from collections import Counter, defaultdict, deque
from hashlib import sha256
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture403 import c, records, require


def intern(table, item):
    return table.setdefault(item,len(table)+1)


def summarize(groups):
    allcounts, conflicted, losses = Counter(), Counter(), Counter()
    types = Counter()
    for counts in groups.values():
        allcounts.update(counts)
        if len(counts)>1:
            conflicted.update(counts)
            key = ''.join(str(q) for q in sorted(counts))
            losses[key] += sum(counts.values())-max(counts.values())
            types[key]+=1
    return dict(observations=sum(allcounts.values()),groups=len(groups),conflicts=sum(types.values()),
                classes=dict(types),counts={str(q):v for q,v in allcounts.items()},
                affected={str(q):v for q,v in conflicted.items()},
                min_errors=dict(losses),total_min_errors=sum(losses.values()))


def evaluate():
    # Identical keys are compared by exact equality in Python dictionaries.
    # A prefix ID represents the complete sequence, including its length.
    tags = ('full','loss','paths')
    ids = {tag:{} for tag in tags}
    outcomes = {tag:defaultdict(Counter) for tag in tags}
    selected = {tag:defaultdict(Counter) for tag in tags}
    same = {tag:Counter() for tag in tags}
    pairs = Counter()
    for observed,truth in zip(records(),records(True),strict=True):
        name,key,lines = observed
        require(observed[:2]==truth[:2])
        shift = sha256(('403/'+key).encode()).digest()[0]
        ready = [[],[]]
        for side,line in enumerate(lines):
            prefix = dict.fromkeys(tags,0)
            for i,(path,op,status) in enumerate(line):
                q = truth[2][side][i]
                history = {}
                for tag in tags:
                    current = path if tag=='paths' else op
                    code = None if tag=='loss' and (i+shift)%32<4 else status
                    point = (prefix[tag],current)
                    history[tag] = point
                    outcomes[tag][point][q]+=1
                    prefix[tag] = intern(ids[tag], (point,code))
                ready[side].append(history)
        left=defaultdict(deque)
        for i,(path,*_) in enumerate(lines[0]):
            left[path].append(i)
        for j,(path,op,_) in enumerate(lines[1]):
            if not left[path]:
                continue
            i = left[path].popleft()
            if op not in ('H','J','R') and int(sha256(f'424b/{key}/{i}/{j}'.encode()).hexdigest(),16)%32:
                continue
            a,b = truth[2][0][i],truth[2][1][j]
            pairs['total']+=1
            pairs['diff']+=int(a!=b)
            for tag in tags:
                l,r = ready[0][i][tag],ready[1][j][tag]
                selected[tag][l][a]+=1
                selected[tag][r][b]+=1
                same[tag]['same']+=int(l==r)
                same[tag]['diff']+=int(l==r and a!=b)
    require(pairs==dict(total=5938,diff=5905))
    return dict(pairs=pairs,within=same,grouped={part:{k:summarize(g) for k,g in hist.items()}
                for part,hist in [('all',outcomes),('sample',selected)]})


if __name__=='__main__':
    data=evaluate()
    c.verify_or_write('inputs424b.json',data)
    for k,t in data['grouped'].items():
        print(k,{tag:row['total_min_errors'] for tag,row in t.items()})
    print(data['within'])
