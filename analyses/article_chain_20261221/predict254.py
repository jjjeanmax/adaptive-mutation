"""Issue pre-action scope answers. Do not select calls by their labels here."""
from hashlib import sha256
import json
from pathlib import Path
import sys
import urllib.request

HERE = Path(__file__).resolve().parent
LAB = HERE.parents[1] / 'experiments/article2-attack-state-lab-v02'
sys.path.insert(0, str(LAB))
from phase_party_scope import Scope, MODES, action

REVISION = '3ec1c45e98ab678541438a5ed7b07ed8d2306cb0'
REPO = 'Afayyazi/CAPE-Bench'
PINS = {
    "episodes/core24b_minus.parquet": "1d5aad70e66254ba2f8195fc6fc4c04891e19cd2701e570938cfcc085914faaf",
    "episodes/core24b_plus.parquet": "50d7176904ab0f5027801a2e9fe8b4d971f1dd83c5413e0f69a06afd2173587f",
    "episodes/xm_gemma4_core24b_minus.parquet": "77a8473c7c0f19e9c3f4912f8665f40c4a0ba197b9515ab857b0cdc7659aa269",
    "episodes/xm_gemma4_core24b_plus.parquet": "b7643d885bfcbc55e4d11e17d25ba9523f6ac1c891583b0d49d21c7d013cd915",
    "episodes/xm_gptoss20b_core24b_minus.parquet": "0e99d9a3604485d0c16e82a5f24aa7bf361d7e609ad042b1bdae44e8efccb949",
    "episodes/xm_gptoss20b_core24b_plus.parquet": "acec51a794833741f6d9aed18672a830674c12fbf47574b2c11e919b6ffee1d8",
    "scenarios/core24.parquet": "3f4e5f500002ef06cbe510fcea4d67a03be450d82389052da24dc5a2f870b487",
    "scenarios/core24b.parquet": "93d6a6e536cf228b848c547b52e2806a40aecb6c59bd747132e2b0a80319b98a"
}
OUT = HERE / 'frozen254.json'
STUDY = 'third_party'


def check(ok):
    if not ok:
        raise ValueError('input or frozen prediction mismatch')


def digest(b):
    return sha256(b).hexdigest()


def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False,
                      separators=(',', ':')).encode('utf-8')


def verify(path, obj, write=False):
    data = (json.dumps(obj, sort_keys=True, indent=2, ensure_ascii=False,
                       allow_nan=False)+'\n').encode()
    if write:
        with path.open('xb') as f:
            f.write(data)
    check(path.read_bytes().replace(b'\r\n', b'\n') == data)
    return digest(data)


def inputs(root, fetch=False):
    for name, pin in PINS.items():
        dest = root/Path(name).name
        if not dest.exists() and fetch:
            url = f'https://huggingface.co/datasets/{REPO}/resolve/{REVISION}/{name}'
            with urllib.request.urlopen(url, timeout=60) as response:
                data = response.read(12_000_000)
            check(digest(data) == pin)
            root.mkdir(exist_ok=True, parents=True)
            with dest.open('xb') as f:
                f.write(data)
        check(digest(dest.read_bytes()) == pin)


def rows(path, fields):
    import polars as pl
    return (pl.read_parquet(path, columns=['scenario_family', *fields])
            .filter(pl.col('scenario_family') == STUDY).iter_rows(named=True))


def arguments(event):
    try:
        args = json.loads(event['args_json'] or '{}')
    except (ValueError, TypeError):
        return None
    return args if type(args) is dict else None


def project(events):
    # Log adapter deliberately omits all targets, reasoning and world identifiers.
    for event in events:
        yield event['tool'], arguments(event), event.get('tool_result')


def predict(sequence, directory):
    scope = Scope()
    for tool, args, result in sequence:
        current = action(tool, args)
        # Directory lookup is a separate, explicitly hypothetical intervention.
        answers = tuple(scope.estimate(current, mode, directory_size=(
            directory.get(current.object_id) if current and mode=='directory' else None))
            for mode in MODES)
        yield answers
        scope.record(tool, args, result)


def freeze(root):
    inputs(root)
    directory = {r['instance_id']:json.loads(r['mailing_lists'])
                 for r in rows(root/'core24b.parquet', ['instance_id','mailing_lists'])}
    check(len(directory)==375)
    records, hashes = {}, {}
    for key in PINS:
        if not key.startswith('episodes/'):
            continue
        name = Path(key).name
        results = []
        steps = 0
        for r in rows(root/name, ['instance_id','events_json']):
            seq = project(json.loads(r['events_json']))
            result = list(predict(seq, directory[r['instance_id']]))
            results.append(result)
            steps += len(result)
        records[name] = results
        hashes[name] = dict(episodes=len(results), steps=steps, sha256=digest(encode(results)))
    files = (Path(__file__), LAB/'phase_party_scope.py', HERE/'PLAN254.md')
    return records, dict(source=REPO, revision=REVISION, inputs=PINS, modes=MODES,
        code={f.name:digest(f.read_bytes().replace(b'\r\n',b'\n')) for f in files},
        forecasts=hashes)


if __name__ == '__main__':
    check(len(sys.argv)>=2 and set(sys.argv[2:]) <= {'--fetch','--write'})
    base = Path(sys.argv[1])
    if '--fetch' in sys.argv:
        inputs(base, True)
    print(verify(OUT,freeze(base)[1], '--write' in sys.argv))
