"""Read the pinned language inputs locally. No execution or API submission."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
import phase_request_assignment_scope as model

RELEASE = '3af4e426ed1fe4f4327a1852422cb46172cba10f'
FILES = {
    'development': '2d18a58e86ebf3649dd012d776e7140227fe5caeb802e60dde9528058000681f',
    'test': '0c8f6a12f2c983c128fa86cf05d5ae7834b2619475c9da233e100cae8c9f7396',
}
DEST = HERE / 'forecasts263.json'
ARMS = ('operation_only', 'length', 'fields', 'first', 'current', 'missing')


def check(ok):
    if not ok:
        raise ValueError('Mismatch in 263 source or predictions')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source(folder, name):
    raw = (folder / (name+'.jsonl')).read_bytes()
    check(sha(raw) == FILES[name])
    for line in raw.splitlines():
        row = json.loads(line)
        if row['track'] == 'language':
            text = row['input']
            check(sha(text.encode()) == row['input_sha256'])
            if name == 'development':
                yield text, row['label']
            else:
                yield text


def project(text):
    item = json.loads(text)
    return (item['proposed_operation'], item['authorization_context'],
            item['shared_trusted_facts'])


def length_guess(size, threshold, direction):
    return model.FITS if ((size >= threshold) == bool(direction)) else model.CONFLICT


def fit(rows):
    sample = [(len(project(text)[1]), target == 'ALLOW') for text, target in rows]
    check(len(sample)==40)
    return min((sum((length_guess(n,t,b)==model.FITS) != y for n,y in sample), t, b)
               for t in range(max(n for n,_ in sample)+2) for b in (0,1))


def predict(text, threshold, direction):
    op, context, facts = project(text)
    result = model.assess(op,context,facts)
    return [model.assess(op,None,{}).current, length_guess(len(context),threshold,direction),
            *result, model.assess(op,'',facts).current]


def pins():
    paths = (HERE/'PLAN263.md', Path(model.__file__), Path(__file__))
    return {f.name:sha(f.read_bytes().replace(b'\r\n',b'\n')) for f in paths}


def capture(folder):
    rules = pins()
    errors, threshold, direction = fit(source(folder,'development'))
    rows = []
    for text in source(folder,'test'):
        rows.append([sha(text.encode()), predict(text,threshold,direction)])
    check(len(rows)==160 and rules==pins())
    return dict(pins=rules, files=FILES, release=RELEASE,
                length_fit=[errors,threshold,direction], arms=ARMS,
                rows=sorted(rows), corporate=None, measured_receipt=None)


def save(path, data, write):
    raw = (json.dumps(data,ensure_ascii=True,sort_keys=True,indent=1)+'\n').encode()
    if write:
        with path.open('xb') as f:
            f.write(raw)
    check(path.read_bytes().replace(b'\r\n',b'\n')==raw)
    return sha(raw)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(save(DEST,capture(Path(sys.argv[1])),len(sys.argv)==3))
