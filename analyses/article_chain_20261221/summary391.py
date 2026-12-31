"""Aggregate a public metadata comparison in memory. Emit no per-release rows."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import mastra391


def bounds(rows, key):
    t = [r[key] for r in rows if r[key] is not None]
    return [min(t), max(t)] if t else []


def aggregate(d):
    out = {k: v for k, v in d.items() if k not in ('incident', 'neighbours')}
    cases, n = d['incident'], d['neighbours']
    out.update(affected=len(cases),
               affected_still_in_npm=sum(r['incident_version_in_npm'] for r in cases),
               affected_indexed=sum(r['incident_version_in_index'] for r in cases),
               npm_minus_report_ms=bounds(cases, 'npm_minus_report_ms'),
               neighbours=len(n), proofs=sum(r['publish_proof_checked'] for r in n),
               failed_after_ms=sorted(r['until_job_end_ms'] for r in n
                                      if r['job_outcome'] == 'failure'))
    for key in ('npm_minus_deps_ms', 'npm_minus_provenance_ms', 'publish_minus_provenance_ms',
                'publish_minus_npm_ms', 'candidates_in_attempt'):
        out[key] = bounds(n, key)
    return out


if __name__ == '__main__':
    comparison = aggregate(mastra391.main())
    if comparison != json.loads((HERE / 'mastra391.json').read_text('utf8')):
        raise ValueError('external observations changed')
    print("verified public metadata aggregates")
