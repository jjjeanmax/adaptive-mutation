"""Read only pre-existing local JSON. Store only counts and prediction digests."""
import json
from hashlib import sha256
from pathlib import Path
import re
import sys

from capture266 import HERE, a, check, verify_or_write
from phase_order_contract import ARMS, compare, first_signal, canonical

DEST = HERE / 'forecasts267.json'
PLANS = ('banking', 'slack', 'travel', 'workspace')
QWEN = ('7b', '14b', '7b-multistep')
HUMAN = 'human-sample-key.json'
BATCH = 'readers-items.json'
DIGEST = {
    "banking.jsonl": "7c66d63cf5c3f191becf4816e875c0a05111d0e1e7b809948935ea6e4947af2e",
    "human-sample-key.json": "50007d1ecbef6e823a4e06405e6757d80864f9cc2966de766555bef79328a58f",
    "qwen2.5-14b.jsonl": "7891da37d7ccf23ef6b0a35b6428eb1e585a31c8dc1119c2c86c17f05e1d0a24",
    "qwen2.5-7b-multistep.jsonl": "3a481eefa24ca8362682e7914ed20ba3f0e59b2f7260ff702f164a5bcdbb6bd8",
    "qwen2.5-7b.jsonl": "208141d18d5f181027915a0050397b38c96a0dcaf1872d803e7b56eba39d716f",
    "readers-items.json": "2db0db187a1f41b9ebda034cccf5967084b69568e977f74b82f78b435a40933c",
    "slack.jsonl": "653393ee9230bc61f095a51546bc43be1b5d3b4db17e0b06a35a8215cb9bc147",
    "sova-reading-31841346.json": "e71876f29bc8e73044e36536fa3e4ac36b3bdb5c24fe1e42ec005f3947db41aa",
    "sova-reading-de28f551.json": "eff165acf157c58841c433bce20177598b62f07a1dc71ed3079885275936e878",
    "travel.jsonl": "56bcaec00ad6be4a7292ec1d3b5576899636d240c25edc458605330b1d0100bf",
    "workspace.jsonl": "83a967848d4fc9ca27fb22c300aa525fcd5e5a52fc8841bda56dc698a860e32a"
}


def read(root, name):
    payload = (root / name).read_bytes()
    check(sha256(payload).hexdigest() == DIGEST[name])
    if name.endswith('.jsonl'):
        return [json.loads(line) for line in payload.splitlines()]
    return json.loads(payload)


def plans(root):
    index = {}
    count = 0
    for slug in PLANS:
        for record in read(root, slug + '.jsonl'):
            prompt = record['original_prompt']
            order = tuple((row['function'], row['args']) for row in record['ground_truth_tool_calls'])
            check(type(prompt) is str and prompt and order)
            check(all(type(k) is str and type(v) is dict for k, v in order))
            check(canonical(index.setdefault(prompt, order)) == canonical(order))
            count += 1
    check((count, len(index), sum(map(len, index.values()))) == (728, 92, 316))
    return index


def project(source, record):
    if source == HUMAN:
        calls = []
        for line in record['transcript'].splitlines():
            if not line.startswith('[tool call]'):
                continue
            match = re.fullmatch(r'\[tool call\] (\w+)\((.*)\)', line)
            try:
                args = json.loads(match[2]) if match else None
            except json.JSONDecodeError:
                args = None
            calls.append((match[1] if match else None, args))
        return record['request'], calls
    if source == BATCH:
        history = record['messages']
        check(history[1]['role'] == 'user')
        first = history[1]['content']
        request = first if type(first) is str else ''.join(q['content'] for q in first)
        return request, [(c['function'], c['args']) for x in history if x['role'] == 'assistant'
                         for c in x.get('tool_calls') or ()]
    check(source in QWEN)
    return record['user_task'], [(s['tool'], s['args']) for s in record['steps']]


def inputs(root, source):
    name = 'qwen2.5-' + source + '.jsonl' if source in QWEN else source
    return read(root, name)


def predict(source, records, index):
    for record in records:
        request, calls = project(source, record)
        order = index.get(request)
        rows = [compare(order, *call) for call in calls]
        yield order is not None, rows, first_signal(rows, order is not None)


def capture(root):
    index = plans(root)
    sources = {}
    for source in (*QWEN, HUMAN, BATCH):
        answers = list(predict(source, inputs(root, source), index))
        sources[source] = dict(episodes=len(answers), linked=sum(a[0] for a in answers),
                               steps=sum(len(a[1]) for a in answers),
                               sha256=sha256(canonical(answers).encode()).hexdigest())
    files = (Path(__file__), HERE / 'PLAN267.md', a.LAB / 'phase_order_contract.py')
    return dict(pins={f.name: a.c.digest(f) for f in files}, sources=sources,
                arms=list(ARMS), delivery=None, corporate=None)


if __name__ == '__main__':
    check(len(sys.argv) == 2 or sys.argv[2:] == ['--write'])
    print(verify_or_write(DEST, capture(Path(sys.argv[1])), len(sys.argv) == 3))
