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
