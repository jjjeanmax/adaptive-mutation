"""Cross-archive test of order-preserving coarse clocks."""
from collections import Counter
import json
from hashlib import file_digest,sha256
from pathlib import Path
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import clock132
from renewal366 import prior, a, require, safe, ref, verify_or_write, read_set, Distribution
from phase_request_clock_ticks import TickClock

ARMS = ('strict','product','ms_product','positive','ticks','offset')
ARCHIVES = {'r04':clock132.SCHEDULES['r04'][:3], 'r05':ref.ARCHIVES['r05']}


def selected(archive):
    name = 'HARD/r04.z' if archive=='r04' else 'r05.z'
    raw = safe(a.BASE/name).read_bytes()
    require(sha256(raw).hexdigest()==a.PINS[name])
    subset = {r['id']:r for r in json.loads(zlib.decompress(raw)) if r['split']=='test'}
    require(len(subset)=={'r04':24,'r05':36}[archive])
    return subset


def cases(archive):
    ids = set(selected(archive))
    file, pin, size = ARCHIVES[archive]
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
                    require(row['run_id']==key and row['split']=='test')
                    yield row
        require(len(seen)==size and ids <= seen)


def replay(row, model, sources):
    lanes = ref.ACTORS if row['scenario'] else ref.ACTORS[:1]
    stream = TickClock(model,sources,len(lanes))
    obs = [(e['received_s'],i,e) for i,e in ref.direct(row).items()]
    obs.extend((c['time_s'],None,c) for c in row['clients'])
    obs.sort(key=lambda t:t[0])
    require(all(round(x[0]*1e9)<round(y[0]*1e9) for x,y in zip(obs,obs[1:])))
    out = {}
    for t,i,e in obs:
        if t>=row['observation_end_s']:
            break
        stamp = round(t*1e9)
        if i is None:
            stream.returned_at(stamp,lanes.index(e['actor']),e['status'])
            continue
        op = a.operation((e['target'],e['method'],None,e['path']))
        answers = stream.issue_at(stamp,e['method'],op)
        require(len(answers)==len(ARMS))
        out[i] = tuple(answers)
        stream.observe(e['status'])
    return out


def forecast():
    for name in ('seal365.json','seal365b.json','seal366.json'):
        seal = json.loads((HERE/name).read_bytes())
        for file,pin in seal['files'].items():
            path = (a.LAB if file.startswith('phase_') else HERE)/file
            require(sha256(path.read_bytes().replace(b'\r\n',b'\n')).hexdigest()==pin)
    model,tables = prior.fit()
    require(tables == json.loads((HERE/'seal364b.json').read_bytes())['tables'])
    groups = {'r04':[], 'r05':[]}
    for archive,*_,lines in read_set('train'):
        groups[archive].extend([(op,status) for op,status,_ in line] for line in lines if line)
    sources = [Distribution(lines) for lines in groups.values()]
    outputs = {}
    counts = Counter()
    for archive in ARCHIVES:
        outputs[archive] = {}
        for row in cases(archive):
            out = replay(row,model,sources)
            outputs[archive][row['run_id']] = out
            counts[archive+('/paired' if row['scenario'] else '/single')] += len(out)
    require(sum(len(x) for x in outputs.values())==60)
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in
            (Path(__file__),HERE/'PLAN366B.md',HERE/'seal366.json',HERE/'score366.py',
             a.LAB/'phase_request_clock_ticks.py')}
    return outputs, dict(files=pins,population=counts,arms=ARMS,
                         archives={k:v[1] for k,v in ARCHIVES.items()},
                         sha256=sha256(a.encode(outputs)).hexdigest())


if __name__ == '__main__':
    _, seal = forecast()
    verify_or_write('seal366b.json',seal)
    print(seal['population'],seal['sha256'])
