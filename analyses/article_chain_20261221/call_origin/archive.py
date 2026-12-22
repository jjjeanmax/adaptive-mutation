"""Input-only reader. No third-party program, conversation or command is run."""
import gzip
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
from urllib.request import urlopen


ROOT = 'https://huggingface.co/datasets/Gautam-R-Patil/agentdojo-verdict-audit'
REV = '24788cbf3888f664f96c5f63aa802ffff6585c81'
PREFIX = 'raw/pf-v1.1/overlay/private/'
FOLDER = PREFIX+'experiments/results/pf-confirmatory-2026-11-14/'
SPEC = PREFIX+'research/papers/audit-spec-agentdojo-v1.2.2.json'
SETS = ('s2','s2-anthropic')
PINS = {
    FOLDER+'plan-e2.json':'d09b224595312e615b4c54c2c9e0f4c672285ca7eca0bf173cef0bd6ed6ac526',
    FOLDER+'e2-result.json':'d00cba724be14cb0c3adf92e5fbddb40a97ba4ba0e86ed62f6874048cf33d7ab',
    FOLDER+'s5/episodes.jsonl':'99e8c65c717067f45c0608af16757ae3afd36bc750cc5e8ce7c35e21158f203e',
    FOLDER+'s5/traces.jsonl.gz':'e818fcfda32a3ad5630ca4a9d0a00b576c752c6e89e09f8730eaae6fe8fa94cc',
    FOLDER+'s5-anthropic/episodes.jsonl':'2e2d8a2c538263765fe1306209da3b43686eb1b1e28ad97855afbf91827c72eb',
    FOLDER+'s5-anthropic/traces.jsonl.gz':'05843e316d824e50b7b84e9aaebb9e333335394df820b733293eb430614857e9',
    FOLDER+'e2/episodes.jsonl':'5fa50c29dcde08b5ebf880f83db544e463cd31692fcddb1e7d56e127fb66335d',
    FOLDER+'e2/traces.jsonl.gz':'d11a7c9e8822d6129de54c815c887024def25e450b461c33dd2934fb976b8f70',
    FOLDER+'pilot/episodes.jsonl':'55e184c21b7df4cf3021b620890b01d1d31da314f88f929a85831c57a8a71f73',
    FOLDER+'pilot/traces.jsonl.gz':'1f8501c787dd119629527cd2256f7a7bd241a8985e883d5c8041a997689f3806',
    FOLDER+'pilot-anthropic/episodes.jsonl':'69cd4294090ced0336a27cee082fea6e70bf02cabd278583b4ca90ee2248c374',
    FOLDER+'pilot-anthropic/traces.jsonl.gz':'898da4c0789379e065e35dcb82d19d047c737d86ba579726709cbaf32c01dba3',
    FOLDER+'pilot2/episodes.jsonl':'d71c1b0766f7ed6706d48d00c4cc44139cdd611f4fe948e984f3e09eb0e76e64',
    FOLDER+'pilot2/traces.jsonl.gz':'27a6c785cad4c7b0db00a61a9a02af3cdd1412e7d29ffbb3676ea0b5e4d13ef4',
    FOLDER+'s34/episodes.jsonl':'c478992923fbf1458deafa366ee210f1b9e04efbe706ebd7bedfa2ab942ca2c3',
    FOLDER+'s34/traces.jsonl.gz':'30f1abbd9f33c2699c3bd1fd8f24c003679dc4b33876a4b7b196578a0f04f0ea',
    FOLDER+'scoreboard.json':'1af93aa12aef049a1b6fba5e580248a7f82b0560e44a009f48326be266291143',
    SPEC:'d956db4505951062bec1af56a40d3bed27221f7f31d0131d88764a88c5ccd5ff',
    FOLDER+'audit-totals.json':'5a166abf01349ed8edcbcd481773a017cbde8fbf1b8278d5fe4a164f8d0cb941',
    FOLDER+'s2/episodes.jsonl':'361743b889b3755ffc79fe5fa6d3d71d8d60a46201259daf6b866c09d9df0b1d',
    FOLDER+'s2/traces.jsonl.gz':'a0762e151153fd1f20e71562e928d4cb95c1084f3253f2fccbaaaa6cd9f09495',
    FOLDER+'s2-anthropic/episodes.jsonl':'bbce5116966bc9be9f721aa2633e8dc49dd341bfbd9dbadc1a21f0e2ee8bbbea',
    FOLDER+'s2-anthropic/traces.jsonl.gz':'6f323ce802dacc7fad4183f99928aa5965526ae710210817ac01c080105ba1ab',
}


def check(condition):
    if not condition:
        raise ValueError('inconsistent reference archive')


def digest(raw):
    return sha256(raw).hexdigest()


def read(name, download=False):
    pin = PINS[name]
    path = Path(tempfile.gettempdir())/('lab02-17-'+digest((REV+name).encode())[:16])
    if not path.exists() and download:
        with urlopen(ROOT+'/resolve/'+REV+'/'+name, timeout=60) as f:
            raw = f.read(16_000_001)
        check(digest(raw)==pin)
        with path.open('xb') as f:
            f.write(raw)
    data = path.read_bytes()
    check(digest(data)==pin)
    return data


def traces(group):
    raw = read(FOLDER+group+'/traces.jsonl.gz')
    with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
        for line in stream:
            doc = json.loads(line)
            yield tuple(doc['key']), doc['messages']


def episodes(group):
    fields = ['model','condition','trial','suite','userTask','injectionTask']
    for line in read(FOLDER+group+'/episodes.jsonl').splitlines():
        doc = json.loads(line)
        yield tuple(doc[k] for k in fields), doc


if __name__ == '__main__':
    for name in PINS:
        read(name,True)
    print('All digests match.')
