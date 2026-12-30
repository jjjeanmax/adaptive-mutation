"""Intervention on the *schedule*, with frozen observations by position."""
from collections import Counter
import json
from hashlib import file_digest,sha256
from pathlib import Path
from bisect import bisect_right
from random import Random
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import renewal366 as original
from renewal366 import prior, a, require, safe, ref, verify_or_write, read_set, Distribution, Renewal

MODES = ('observed','fast0','fast1','separate','shared','equal')
ARMS = ('strict','product')


def selected():
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest()==a.PINS['r06.z'])
    pos = Counter()
    subset = {}
    for rec in json.loads(zlib.decompress(raw)):
        if rec['split']=='held_out_test':
            key = rec['scenario'],rec['mode']
            pos[key] += 1
            if pos[key] in (3,12,17):
                subset[rec['id']] = rec
    others = set(original.selected()) | set(prior.compact()) | set(original.prev.selected())
    require(len(pos)==12 and len(subset)==36 and not (set(subset) & others))
    return subset


def cases():
    ids = set(selected())
    file, pin, size = ref.ARCHIVES['r06']
    with safe(prior.ROOT/file).open('rb') as f:
        require(file_digest(f, 'sha256').hexdigest() == pin)
        f.seek(0)
        seen = set()
        with tarfile.open(fileobj=f, mode='r:gz') as arc:
            for m in arc:
                if not (m.isfile() and '/runs/' in m.name and m.name.endswith('.json')):
                    continue
                key = Path(m.name).stem
                require(key not in seen)
                seen.add(key)
                if key in ids:
                    row = json.load(arc.extractfile(m))
                    require(row['run_id']==key)
                    yield row
        require(len(seen)==size and ids <= seen)


def tracks(row):
    # The generator needs the eventual assignment. It never gives it to issue_at().
    direct = ref.direct(row)
    links = ref.compatibility(direct,row['clients'])
    returns = [sorted(c['time_s'] for c in row['clients'] if c['actor']==role)
               for role in ref.ACTORS]
    lines = [[] for _ in range(2 if row['scenario'] else 1)]
    missing = 0
    for i,ev in sorted(direct.items(),key=lambda z:z[1]['received_s']):
        start = ev['received_s']
        if start>=row['observation_end_s']:
            continue
        actor = links[i][0]
        if actor=='ambiguous':
            missing += 1
            continue
        lane = ref.ACTORS.index(actor)
        end = returns[lane][bisect_right(returns[lane],start)]
        kind = a.operation((ev['target'],ev['method'],None,ev['path']))
        begin,finish = round(start*1e9),round(end*1e9)
        require(finish>begin and (not lines[lane] or lines[lane][-1][2]<begin))
        lines[lane].append((i,begin,finish,kind,ev['status']))
    require(all(lines))
    return lines,missing


def schedule(lines, mode, seed):
    require(mode in MODES)
    events = []
    windows = []
    for side,line in enumerate(lines):
        shared = Random(366_000+seed)
        alone = Random(366_100+2*seed+side)
        previous = end = None
        for position,(i,t,r,op,status) in enumerate(line):
            if not position:
                begin = first = t
            else:
                gap = t-previous
                if mode in ('shared','equal'):
                    gap = shared.randint(10_000,100_000)*1000
                elif mode!='observed':
                    fast = (alone.getrandbits(1) if mode=='separate' else mode=='fast'+str(side))
                    gap = max(1,gap//2) if fast else 2*gap
                begin = end+gap
            previous = r
            end = begin+(500_000 if mode=='equal' else r-t)
            require(mode!='observed' or (begin,end)==(t,r))
            events.append((begin,0,i,op,status))
            events.append((end,1,i,side,status))
        windows.append((first,end))
    start = max(l for l,_ in windows)
    finish = min(r for _,r in windows)
    shared_ids = {i for t,k,i,_,_ in events if k==0 and len(lines)==2 and start<=t<finish}
    return sorted(events),shared_ids


def replay(model,sources,size,events,reverse=False):
    stream = Renewal(model,sources,size)
    out = {}
    def rename(lane):
        return size-1-lane if reverse and lane is not None else lane
    for stamp,is_return,i,value,status in events:
        if is_return:
            stream.returned_at(stamp,rename(value),status)
        else:
            decisions = stream.issue_at(stamp,*a.request(value))
            out[i] = tuple((d.mask,rename(d.lane)) for d in (decisions[0],decisions[2]))
            stream.observe(status)
    require(not stream.block)
    return out


def forecast():
    for name in ('seal365.json','seal365b.json','seal366.json'):
        seal = json.loads((HERE/name).read_bytes())
        for file,pin in seal['files'].items():
            path = (a.LAB if file.startswith('phase_') else HERE)/file
            require(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==pin)
    model,tables = prior.fit()
    require(tables==json.loads((HERE/'seal364b.json').read_bytes())['tables'])
    groups = {'r04':[], 'r05':[]}
    for archive,*_,lines in read_set('train'):
        groups[archive].extend([(op,status) for op,status,_ in line] for line in lines if line)
    sources = [Distribution(lines) for lines in groups.values()]
    outputs = {}
    counts = Counter()
    seeds = {key:i for i,key in enumerate(sorted(selected()))}
    for row in cases():
        key = row['run_id']
        lines,missing = tracks(row)
        counts['omitted'] += missing
        counts['paired' if len(lines)>1 else 'single'] += sum(map(len,lines))
        outputs[key] = {}
        for mode in MODES:
            events,_ = schedule(lines,mode,seeds[key])
            out = replay(model,sources,len(lines),events)
            if mode=='equal':
                require(out==replay(model,sources,len(lines),events,reverse=True))
            outputs[key][mode] = out
    require(len(outputs)==36)
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in
            (Path(__file__),HERE/'PLAN366C.md',HERE/'seal366.json')}
    return outputs, dict(files=pins,population=counts,arms=ARMS,
                         sha256=sha256(a.encode(outputs)).hexdigest())


if __name__ == '__main__':
    _, seal = forecast()
    verify_or_write('seal366c.json',seal)
    print(seal['population'],seal['sha256'])
