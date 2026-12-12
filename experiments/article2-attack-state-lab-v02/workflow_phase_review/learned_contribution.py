"""Paired output interventions at the learned heads, with the original phase stream and inputs."""
import argparse
from collections import Counter
import gzip
import hashlib
import itertools
import json
import math
from pathlib import Path

from .replay import CODES, PERIOD_NS, TEST, TICKS
from .stream import PhaseStream


LOGITS = {''.join(map(str, points)): tuple(2 if bit else -2 for bit in points)
          for points in itertools.product((0,1), repeat=2)}
LOGITS.update({'01_more_confident':(-6,6), '10_less_confident':(.25,-.25)})
EVIDENCE = ('binding','tick_ns','work_at_snapshot','snapshot_ns','evidence_ids','admission_integrity','work_basis')
OUTPUT = Path(__file__).with_name('learned_contribution_v1.json')


def counterfactual_heads(stream, logits):
    """Change this in-memory model only. Each stream has independently loaded its frozen file."""
    for code, z in zip(CODES, logits, strict=True):
        head = stream.model.heads[code]
        head['weights'] = [0.0] * len(head['weights'])
        head['intercept'] = z * head['temperature']


def controls():
    frozen_report = json.loads((TEST.parent/'result.json').read_bytes())
    counts = {name:Counter() for name in LOGITS}
    seen = set()
    archives = sorted(TEST.glob('g*.json.gz'))
    if {p.name for p in archives} != frozen_report['test_input_sha256'].keys():
        raise ValueError('incomplete original TEST cohort')
    for path in archives:
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != frozen_report['test_input_sha256'][path.name]:
            raise ValueError('published source differs')
        data = json.loads(gzip.decompress(raw))
        for owner, sid in enumerate(data['sid']):
            if sid in seen:
                raise ValueError('duplicate archived SID')
            seen.add(sid)
            outputs = {name:[] for name in ('frozen',*LOGITS)}
            streams = {}
            for name, sink in outputs.items():
                s = PhaseStream('enrolled-caller/'+sid, sid, data['epoch'][owner], 'local-file-service/A+B',
                                data['boot_sha256'], 0, sink.append)
                if name in LOGITS:
                    counterfactual_heads(s, LOGITS[name])
                streams[name] = s
            for _, actor, rev, source, receipt, _, items in data['reads']:
                if actor == owner:
                    for s in streams.values():
                        status = s.ingest({'type':'snapshot', 'binding':s.binding, 'revision':rev, 'source_ns':source,
                                           'complete':True, 'items':items},receipt)
                        if status!='queued':
                            raise ValueError('archived snapshot rejected')
            for s in streams.values():
                s.advance(TICKS*PERIOD_NS)
            historical = [r for r in data['events'] if r[1]==owner and r[2]=='fit']
            if len(historical)!=TICKS:
                raise ValueError('receiver grid incomplete')
            for row, event in zip(outputs['frozen'], historical, strict=True):
                if (row['tick_ns'],row['point'])!=(event[3],dict(zip(CODES,event[5:7],strict=True))) or any(
                        not math.isclose(row['work_probability'][c],event[8][c],rel_tol=0,abs_tol=1e-12)
                        for c in CODES):
                    raise ValueError('unaltered heads disagree with original receiver')
            for arm, logits in LOGITS.items():
                for base, changed in zip(outputs['frozen'], outputs[arm], strict=True):
                    if any(base[key]!=changed[key] for key in EVIDENCE):
                        raise ValueError('input or observation mismatch between paired arms')
                    for c,z in zip(CODES,logits,strict=True):
                        if changed['point'][c] != int(z>0) or not math.isclose(
                                changed['work_probability'][c],1/(1+math.exp(-z)), rel_tol=0,abs_tol=1e-12):
                            raise ValueError('counterfactual did not reach the public W outputs')
                        counts[arm]['binary_values_changed'] += base['point'][c]!=changed['point'][c]
                        counts[arm]['probabilities_changed_over_1e-12'] += abs(
                            base['work_probability'][c]-changed['work_probability'][c])>1e-12
                    counts[arm]['compared_ticks'] += 1
                    counts[arm]['phase_sets_changed'] += base['phases']!=changed['phases']
                    counts[arm]['context_only_sets_changed'] += base['context_only_phases']!=changed['context_only_phases']
                    counts[arm]['phase_reasons_changed'] += base['reason']!=changed['reason']
    if len(seen)!=24:
        raise ValueError('incomplete original TEST enrollment')
    return {'experiment':'scoped phase relation v1, retrospective output interventions',
            'archives':len(archives),'sessions':len(seen),'observed_ticks':len(seen)*TICKS,
            'independent_phase_labels':0,'counterfactuals':{k:{'standardized_logits':list(LOGITS[k]), **v}
                                                           for k,v in counts.items()}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    result = controls()
    if args.save:
        with OUTPUT.open('x',encoding='utf-8',newline='\n') as f:
            json.dump(result,f,indent=2,allow_nan=False)
            f.write('\n')
    elif result!=json.loads(OUTPUT.read_bytes()):
        raise SystemExit('stored output-intervention report differs')
    print(json.dumps(result))
