#!/usr/bin/env python3
"""Read lab01 agent CSV into a provenance-preserving exchange record.

This is an evidence adapter, NOT synthetic defender telemetry or six-class labels.
Missing arrival times, true states, paths and response codes remain unknown.
It intentionally cannot feed Observation.fit without separate suitable telemetry.
"""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

LEGACY={'ts','step','ip','ok','latency_ms','re_resolves','error'}
REQUIRED={'ts_start','ts_end','step','attempted_ip','ok','latency_ms','re_resolves','resolved_ip','error'}


def convert(csv_path, output, run_id):
    source=Path(csv_path);destination=Path(output)
    if source.resolve()==destination.resolve(): raise ValueError('Input cannot be overwritten.')
    digest=hashlib.sha256(source.read_bytes()).hexdigest()
    rows=[]
    with source.open(newline='',encoding='utf-8-sig') as handle:
        reader=csv.DictReader(handle)
        modern=REQUIRED.issubset(reader.fieldnames or [])
        if not modern and not LEGACY.issubset(reader.fieldnames or []):
            raise ValueError('Unknown lab01 CSV schema.')
        for line,r in enumerate(reader,2):
            latency=float(r['latency_ms'])
            start=float(r['ts_start']) if modern else None
            end=float(r['ts_end']) if modern else None
            recorded=None if modern else float(r['ts'])
            known=[v for v in (start,end,recorded,latency) if v is not None]
            if not all(math.isfinite(v) for v in known) or (modern and end<start) or latency<0:
                raise ValueError('Invalid timestamps/latency at CSV line '+str(line))
            ok=int(r['ok'])
            if ok not in (0,1): raise ValueError('Invalid ok flag.')
            rows.append({'schema_version':1,'source_lab':'lab01','consumer_lab':'lab02',
                         'record_kind':'agent_request_observation','run_id':run_id,
                         'source_line':line,'source_sha256':digest,
                         'input_schema':'separate_endpoints' if modern else 'legacy_single_ip',
                         'clock_domain':'unix_epoch_seconds','started_at':start,'completed_at':end,
                         'recorded_at':recorded,'received_by_estimator_at':None,'step':int(r['step']),
                         'attempted_endpoint':r['attempted_ip'] if modern else None,
                         'observed_next_endpoint':r['resolved_ip'] if modern else None,
                         'legacy_recorded_ip':None if modern else r['ip'],
                         'request_succeeded':bool(ok),'latency_ms':latency,
                         're_resolves':int(r['re_resolves']),'error':r['error'],
                         'attack_state':None,
                         'training_eligible':False})
    destination.parent.mkdir(parents=True,exist_ok=True)
    # Exclusive creation preserves all existing material, including invalid old outputs.
    with destination.open('x',encoding='utf-8') as f:
        for row in rows: f.write(json.dumps(row,ensure_ascii=False,allow_nan=False)+'\n')
    return len(rows)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',required=True);p.add_argument('--output',required=True)
    p.add_argument('--run-id',required=True);a=p.parse_args()
    print(json.dumps({'converted_records':convert(a.input,a.output,a.run_id),
                      'training_eligible':False}))
