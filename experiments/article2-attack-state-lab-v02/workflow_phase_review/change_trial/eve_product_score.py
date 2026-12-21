"""Reproduce the exact predictions before joining the private task role journal."""
from collections import defaultdict
from copy import deepcopy
from itertools import product
import json
from pathlib import Path
import sys

from . import eve_blind_score as blind, eve_product as trial, run
from .eve_serial import TTL, BUDGET
from .eve_serial_score import summary
from ..evaluate import require
from ..task_product import ROLES, estimate


ROOT = Path(__file__).with_name('eve_product_measured')
HASHES = {
    "a": {
        "calls.jsonl": "5ddf191a54691a8956677051d383390552fec5b04d85828ebbdce08be585a693",
        "final.jsonl": "8df79043b78e90f8e4d813501f1c2e95bd8349b815ce83fef9f50cb743a055f3",
        "frozen.json": "8beaf5c1d281cccab575d9d2f7f31f6ae9fe1b44682e86174ace0eace1979016",
        "journal.jsonl": "2b3b56db45a3216d6c70328fd963db519ace4135ab5bc63683ae1e24ebfe5d22",
        "permissions.jsonl": "bea1c8231b7cf30789ff95769d322888fca985ea941df6b5af26aabc584c64b4",
        "predictions.jsonl": "4d420aa38571cab0aa551b3adbfabdc204902281d2685107bc388912cd21a7cf",
        "public.json": "c021d9005ec3821156b1bcb080717891a00fa22af2501c537423c6170d2fe280",
        "reader.jsonl": "8cd4f72ad167381e9fc9f51999b197ec23cc9043109651456f5581ed926006b8",
        "truth.jsonl": "9329d5f8465f918d1b05ede08586a5211fa1e7ac53d7e3b7605249dbe146bae2"
    },
    "b": {
        "calls.jsonl": "ab5da77713cd38e9fd9d1a09577f5c40e5d6e496cb839fffbc269c63aae44ceb",
        "final.jsonl": "81c12dddc3ab6203f43ddfbc957cf83b1ffa86e51e6c8d9692b2d8d1c14c99b9",
        "frozen.json": "9dd49bdb5c068e76d1e3e845363f2fd10b0ac92f62657e9aec50fabd5b1e17a5",
        "journal.jsonl": "c0a4ec43125796f0f5bf02213b6accb4dd7fb9cbf19f3f447b4d08c0957401ab",
        "permissions.jsonl": "32bd00bbc27e3015a1fbfefd0e9770570309f83ab5c57d6e711a10eb8d4c8c9f",
        "predictions.jsonl": "1523e1a39ea45e44613bcc0247d6cfc17a87439b3b330ca22c65e7c774660ac0",
        "public.json": "500d88e35f2675f128dd1dc0314bf6afb0b97853e9036a1df65ca550f00f7877",
        "reader.jsonl": "6d37b2981c2c0b3ed570a85f4d1bc6dbe1392c2b0cba272d06da756922239f7e",
        "truth.jsonl": "b51078271a3b653c8c5c585d3dffaf5ed3289773b1d01b43c8f2077ddfd78c63"
    },
    "c": {
        "calls.jsonl": "afe824f3cf7b643bfc05ef2f20445bc4319d3ebee1945e13e9355b603f2ad131",
        "final.jsonl": "9e1d10065f1fee69fe8e017f56c6a2f014a1c71db584c0dc0e533e10352fd1b0",
        "frozen.json": "4dcd6a2cb94ba327c638d5db97d2f6fa086df60221bbac9a62bbd188b34e2d4f",
        "journal.jsonl": "9d4c1ea638f858845acfd396eb1c3a23f98b3b59e0dcc51f26d4b596728d0a39",
        "permissions.jsonl": "68223cfd652cb40cf5a9abd72655ea7458cdd085670085b494cc023b51023bd9",
        "predictions.jsonl": "df076df08701feee89442780adcce6e14843614df19088e52b8f24ef74167ccf",
        "public.json": "9d3cf1983cd8ed2b5686a6fac615fcc2f23b207d1cd5d63cbe93e037664d6b08",
        "reader.jsonl": "74f897b28cc71886314c54cf3c77c8075d7d777c7f33db3c41372b0daa38ce0c",
        "truth.jsonl": "77e5339a94ac10f01fcf3b67d0d820a0ce480a7ac1a47be4e5bb443e01f133c6"
    }
}
METHODS = ('products_only','scoped','forced','loss_aware','phases')


def load(block):
    return blind.load(ROOT/block, HASHES[block])


def stress(identity, events, scope, other, tick):
    """Alter only what is seen in replay. No phase labels and no new latency claims."""
    def withhold(indices):
        modified = deepcopy(events)
        for i in indices:
            report = modified[i][1]['reply']
            keep_bytes = {0:1,4:16,16:64}[scope['width']]
            report['products'] = [p for p in report['products'] if len(p)==2*keep_bytes]
        return estimate(identity, modified, scope, tick, TTL)
    lost = withhold((0,1))
    return dict(neighbor=estimate(identity, events, other, tick, TTL)['scoped'],
                missing_second=estimate(identity, events[:1], scope, tick, TTL)['scoped'],
                missed_extra_once=withhold((1,))['scoped'],
                missed_extra_both=lost['scoped'], robust_both=lost['loss_aware'])


def replay(data, width):
    ends = blind.reproduce(*(data[k] for k in ('public','calls','reader','journal','predictions','frozen')),
                           protocol=trial, permissions=data['permissions'])
    grants, by_pair = {}, defaultdict(list)
    streams = defaultdict(lambda:dict(reader=[],consumer=[]))
    for call in data['calls']:
        r, peer = call['reply'], call['peer']
        if peer=='reader' and r['op']!='deliver':
            continue
        if peer=='registry':
            require(r['width']==width and r['resource']=='file', 'wrong register')
            grants[r['operation']] = call
            by_pair[r['session'],r['version']].append(r['operation'])
        else:
            streams[r['operation']][peer].append(call)
    final = {r['operation']: r for r in data['final']}
    require(len(data['final'])==len(final)==len(grants)==len({r['reply']['slot'] for r in grants.values()})
            ==4*trial.SESSIONS and final.keys()==grants.keys()==ends.keys()==streams.keys(),
            'incomplete outcome or grant')
    rows = []
    for p in data['predictions']:
        ident = {k:p[k] for k in trial.blind.SCOPE}
        op, t = p['operation'], p['tick_ns']
        obs = streams[op]
        src, dst = obs['reader'], obs['consumer']
        require(len(src)==len(dst)==3 and dst[1]['arrived_ns'] < t <= p['issued_ns']
                <= p['received_ns'] < ends[op], 'late or noncausal prefix')
        events, scope = trial.inputs(list(zip(src[:2],dst[:2])),grants[op])
        pair = by_pair[p['session'],p['version']]
        require(len(pair)==2 and op in pair, 'not a concurrent pair')
        neighbor = pair[1-pair.index(op)]
        _, other = trial.inputs([],grants[neighbor])
        require(other['available_ns'] < t, 'neighbor unavailable')
        outputs = []
        for i, write in enumerate(dst):
            reply = write['reply']
            values = reply['products']
            require(reply['measured_bytes']==64*(i+1) and reply['slot']==scope['slot']
                    and bytes.fromhex(src[i]['reply']['data'])==bytes(range(i*64,64*(i+1))),
                    'different inputs or destinations')
            outputs.append({len(v):v for v in values})
            require(len(outputs[-1])==len(values) and outputs[-1].keys()==outputs[0].keys(),
                    'inconsistent product lengths')
        merged = sorted(''.join(d[n] for d in outputs) for n in outputs[0])
        require(blind.equal(final[op], dict(ident, slot=scope['slot'], stored_bytes=192,
                sha256=run.digest(bytes(range(192))), products=merged)), 'final products changed')
        delay = p['received_ns']-p['start_ns']
        rows.append(dict(**ident,delay_ns=delay,compute_ns=p['issued_ns']-t,in_time=delay<=BUDGET,
                         **p['estimate'],stress=stress(ident,events,scope,other,t)))
    return rows


def join(rows, jobs, truth):
    require(len(truth)==len(jobs)==trial.SESSIONS
            and {tuple(r['bits']) for r in truth}==set(product((0,3,5),repeat=4)), 'not factorial')
    labels = {}
    for job, actual in zip(jobs,truth):
        require(blind.equal(actual,dict(job,bits=actual['bits'])), 'changed session or task')
        for i, bit in enumerate(actual['bits']):
            labels[job['session'],job['tasks'][i%2],1+i//2] = 'q'+str(bit)
    for row in rows:
        row['label'] = labels.pop((row['session'],row['task'],row['version']))
    require(not labels, 'missing result')
    return rows


def group(rows):
    live = {k:blind.metric(rows,k) for k in METHODS}
    offline = {}
    for case in rows[0]['stress']:
        guesses = [(r['stress'][case],r['label']) for r in rows]
        offline[case] = dict(n=len(guesses), correct=sum(g==[y] for g,y in guesses),
                             wrong=sum(len(g)==1 and y not in g for g,y in guesses),
                             ambiguous=sum(len(g)>1 for g,y in guesses),
                             excluded=sum(y not in g for g,y in guesses))
    return dict(live=live,offline=offline,delivery=summary([r['delay_ns'] for r in rows]),
                compute_and_serialize=summary([r['compute_ns'] for r in rows]))


def report(rows):
    return dict(overall=group(rows), by_role={k:group([r for r in rows if r['label']==k]) for k in ROLES})


def score():
    data = {b:load(b) for b in trial.BLOCKS}
    predicted = {b:replay(data[b],w) for b,w in trial.BLOCKS.items()}
    blocks = {b:join(predicted[b],d['public']['jobs'],d['truth']) for b,d in data.items()}
    rows = [r for block in blocks.values() for r in block]
    require(len({r['operation'] for r in rows})==len(rows) and len({r['session'] for r in rows})==243,
            'reused trial identifiers')
    return dict(plan=trial.PLAN, collector='dbb544afaa9879591d56039baad45a18b24f5887', pins=HASHES,
                scope='programmed purposes only, no real incident or autonomy labels',
                budget_ns=BUDGET, blocks={b:report(block) for b,block in blocks.items()}, all=report(rows),
                calls=sum(len(d['calls']) for d in data.values()), sessions=len(rows)//4)


if __name__ == '__main__':
    result = score()
    if sys.argv[1:]==['--verify']:
        require(blind.equal(result,run.parse((ROOT/'summary.json').read_bytes())), 'product replay changed')
        print('same-file task products reproduced')
    else:
        print(json.dumps(result,indent=2,sort_keys=True))
