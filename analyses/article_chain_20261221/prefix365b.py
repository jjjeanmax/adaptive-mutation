"""Protocol 365B. Seal operation-only attribution on a separate R06 subset."""
from collections import Counter
import json
from hashlib import file_digest,sha256
from pathlib import Path
import sys
import tarfile
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import anonymous365 as prior
from anonymous365 import a, require, safe, ref, records, verify_or_write
from calibrate364 import read_set
from phase_request_prefix_odds import Distribution, PrefixOdds


def selected():
    raw = safe(a.BASE/'r06.z').read_bytes()
    require(sha256(raw).hexdigest()==a.PINS['r06.z'])
    pos = Counter()
    subset = {}
    for rec in json.loads(zlib.decompress(raw)):
        if rec['split']=='held_out_test':
            key = rec['scenario'],rec['mode']
            pos[key] += 1
            if pos[key] in (9,10,15):
                subset[rec['id']] = rec
    require(len(pos)==12 and len(subset)==36 and not (set(subset) & set(prior.compact())))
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


def replay(row, model, sources, reverse):
    size = 2 if row['scenario'] else 1
    stream = PrefixOdds(model,sources,size)
    out = {}
    for i, item, status in records(row, reverse):
        if i is None:
            stream.returned(item,status)
            continue
        result = stream.issue(*a.request(item))
        def lane(k):
            return 1-k if reverse and k is not None else k
        out[i] = (result.all_lanes, result.strict, result.loose,
                  lane(result.strict_lane), lane(result.loose_lane))
        stream.observe(status)
    return out


def forecast():
    seal = json.loads((HERE/'seal365.json').read_bytes())
    for name,pin in seal['files'].items():
        path = (a.LAB if name.startswith('phase_') else HERE)/name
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
        out = replay(row, model, sources, False)
        if row['scenario']:
            require(out == replay(row, model, sources, True))
        outputs[row['run_id']] = out
        counts['paired' if row['scenario'] else 'single'] += len(out)
    require(len(outputs)==36)
    pins = {f.name:sha256(f.read_bytes().replace(b'\r\n',b'\n')).hexdigest() for f in
            (Path(__file__),HERE/'PLAN365B.md',HERE/'seal365.json',a.LAB/'phase_request_prefix_odds.py')}
    return outputs, dict(files=pins,population=counts,training={k:sum(map(len,v)) for k,v in groups.items()},
                         sha256=sha256(a.encode(outputs)).hexdigest())


if __name__ == '__main__':
    _, seal = forecast()
    verify_or_write('seal365b.json', seal)
    print(seal['population'],seal['sha256'])
