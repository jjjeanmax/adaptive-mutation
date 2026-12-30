"""On-line estimation on replays with no current identity, outcome or scenario."""
from collections import Counter
import json
from hashlib import file_digest,sha256
from pathlib import Path
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import prefix365b as prev
from prefix365b import prior, a, require, safe, ref, verify_or_write, read_set, Distribution
from phase_request_renewal import Renewal

ARMS = ('strict','renewal','product','conditioned','ms_renewal','ms_product','ms_conditioned')


def selected():
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest()==a.PINS['r06.z'])
    pos = Counter()
    subset = {}
    for rec in json.loads(zlib.decompress(raw)):
        if rec['split']=='held_out_test':
            key = rec['scenario'],rec['mode']
            pos[key] += 1
            if pos[key] in (2,11,16):
                subset[rec['id']] = rec
    require(len(pos)==12 and len(subset)==36 and not (set(subset) & (set(prior.compact()) | set(prev.selected()))))
    require(Counter(x['profile'] for x in subset.values()) ==
            {'higher_legit':12, 'nominal':12, 'slower_agent':12})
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


def replay(row, model, sources, *, flip=False):
    # Number of configured connections is known, their functions are not.
    lanes = ref.ACTORS if row['scenario'] else ref.ACTORS[:1]
    stream = Renewal(model,sources,len(lanes))
    scale = 7 if flip else 1
    if flip:
        lanes = lanes[::-1]
    obs = [(e['received_s'],i,e) for i,e in ref.direct(row).items()]
    obs.extend((c['time_s'],None,c) for c in row['clients'])
    obs.sort(key=lambda t:t[0])
    require(all(x[0]<y[0] for x,y in zip(obs,obs[1:])))
    out = {}
    for t,i,e in obs:
        if t>=row['observation_end_s']:
            break
        stamp = scale*round(t*1e9)
        if i is None:
            stream.returned_at(stamp,lanes.index(e['actor']),e['status'])
            continue
        op = a.operation((e['target'],e['method'],None,e['path']))
        answers = stream.issue_at(stamp,e['method'],op,units=(1,scale*1_000_000))
        require(len(answers)==len(ARMS))
        out[i] = tuple((mask, len(lanes)-1-k if flip and k is not None else k)
                       for mask,k in answers)
        stream.observe(e['status'])
    return out


def forecast():
    for name in ('seal365.json','seal365b.json'):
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
    for row in cases():
        out = replay(row,model,sources)
        require(out==replay(row,model,sources,flip=True))
        outputs[row['run_id']] = out
        counts['paired' if row['scenario'] else 'single'] += len(out)
    require(len(outputs)==36)
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in
            (Path(__file__),HERE/'PLAN366.md',HERE/'seal365b.json',a.LAB/'phase_request_renewal.py')}
    return outputs, dict(files=pins,population=counts,arms=ARMS,
                         sha256=sha256(a.encode(outputs)).hexdigest())


if __name__ == '__main__':
    _, seal = forecast()
    verify_or_write('seal366.json',seal)
    print(seal['population'],seal['sha256'])
