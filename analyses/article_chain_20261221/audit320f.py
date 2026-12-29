"""Audit 320E outputs with a direct join, including equal-time failure groups."""
from base64 import b64decode
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys
import zlib

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
import score317b as bench
import capture320c as source

DEST = HERE/'audit320f.json'


def column(entry):
    size, code, pin = entry
    data = zlib.decompress(b64decode(code,validate=True))
    if len(data)!=3*size or sha256(data).hexdigest()!=pin:
        raise ValueError('column')
    return data[1::3]


def calculate(root):
    data = json.loads((HERE/'forecasts320e.json').read_bytes())['results']
    reference = json.loads((HERE/'scores320f.json').read_bytes())['scores']
    result = defaultdict(Counter)
    stamp = source.p.stamp
    for rec, recorded, (_,_,_,views) in zip(source.cap.a.ARCH.m.source(root), data,
                                           bench.old.old.metadata(root),strict=True):
        direct = [e for e in rec['events'] if source.p.direct(e)]
        visible, hidden = [], {}
        for j, e in enumerate(direct):
            if (e['method'],e['path'],e['status'])==('POST','/session',200):
                key = e['server_session_after_id']
                if key in hidden:
                    raise ValueError('duplicate replacement')
                hidden[key] = e['request_id']
            else:
                visible.append((j,e))
        auth = {e['request_id']:e for e in rec['events'] if e['source']=='auth'}
        receipt = {e['actual_response_binding']['request_id']:source.p.ns(e['time_s'])
                   for e in rec['clients']}
        strict,ties = (column(recorded[f'{name}/both']['unknown']) for name in ('strict','ties'))
        last, group = {}, {}
        for (j, e), x, y in zip(visible,strict,ties,strict=True):
            lane = e['server_session_before_id']
            at = stamp(e)
            if lane not in group:
                if lane not in hidden:
                    group[lane]='initial'
                else:
                    token = hidden[lane]
                    grant = auth[token]
                    previous = last[grant['server_session_before_id']]
                    if not (stamp(previous)<=stamp(grant)<=receipt[token]<=at):
                        raise ValueError('unclassified ordering')
                    if receipt[token]==at:
                        group[lane]='same_receipt'
                    elif stamp(previous)==stamp(grant):
                        group[lane]='same_predecessor'
                    else:
                        group[lane]='strict'
                result['keys'][group[lane]]+=1
            last[lane] = e
            mask = x|y
            for view, phases in views.items():
                q = phases[j]
                bit = 1<<q
                for name in ('all',str(q),f'{q}/{group[lane]}'):
                    t = result[f'{view}/{name}']
                    t['n']+=1
                    t['correct']+=mask==bit
                    t['excluded']+=not mask&bit
                    t['retained_uncertain']+=bool(mask&bit) and mask!=bit
                    t['disagreements']+=x!=y
                    t['changed_from_strict']+=x!=mask
    for name in ('primary','ordered'):
        for category in ('all',*'012345'):
            ref = reference[f'unknown/{name}/both/{category}']
            got = result[f'{name}/{category}']
            if any(got[k]!=ref[k] for k in ('n','correct','excluded')):
                raise ValueError('label mismatch')
    return result


if __name__=='__main__':
    source.check(sys.argv[2:] in ([],['--write']))
    print(source.cap.verify_or_write(DEST,calculate(Path(sys.argv[1])), len(sys.argv)==3))
