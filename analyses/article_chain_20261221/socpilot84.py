"""Count fields, not content, in the published anonymized SOCpilot 400 ZIP.

Input: a ZIP of the pinned public revision. No extraction, network or record
output. Research use only. Preserve anonymization, never attempt to identify
the organization or people. See the upstream DATA_LICENSE.md.
"""
from collections import Counter
import hashlib
import json
from pathlib import Path
import sys
from zipfile import ZipFile

REVISION = '33e413e5a1bac8c64854993904d02c9f7ec1a729'
DIGEST = 'fc0482c7e4f01525db6e33def0cb19117ab6fdd1827064cd10d780a096ff273b'


def inspect(path):
    selected = {}
    with ZipFile(path) as z:
        for info in z.infolist():
            name = info.filename
            if '/artifact_data/' not in name or '/INC_PUBLIC_' not in name or not name.endswith(('.json','.jsonl')):
                continue
            key = name.split('/artifact_data/',1)[1]
            if key in selected or info.file_size>=100000 or len(selected)>=2000:
                raise ValueError('unexpected member')
            selected[key] = z.read(info)
    blob = b''.join(k.encode('ascii')+b'\0'+hashlib.sha256(v).digest() for k,v in sorted(selected.items()))
    if len(selected)!=2000 or hashlib.sha256(blob).hexdigest()!=DIGEST:
        raise ValueError('expected official revision and exact 2000 selected files')
    result = {}
    for batch in ('dataset','heldout'):
        folder = {k.split('/')[1] for k in selected if k.startswith(batch+'/')}
        totals = Counter(incidents=len(folder))
        columns, fields, nested, summary = Counter(),Counter(),Counter(),Counter()
        for case in sorted(folder):
            prefix = batch+'/'+case+'/'
            meta = json.loads(selected[prefix+'incident_meta.json'])
            columns.update(meta.keys())
            quality = json.loads(selected[prefix+'evidence/conversion_quality.json'])
            totals['workflow_stages'] += quality['task_count']
            totals['workflow_scope'] += int(quality['task_semantics']=='workflow_stage_not_response_action')
            totals['human_rows'] += len(selected[prefix+'incident_human_actions.jsonl'].splitlines())
            totals['recorded_actions'] += quality['recorded_action_count']
            for row in selected[prefix+'incident_telemetry.jsonl'].splitlines():
                item = json.loads(row)
                totals['telemetry'] += 1
                totals['from_soar'] += int(item['source_type']=='SOAR_EXPORT')
                fields.update(item.keys())
                nested.update(item['details'].keys())
                summary.update(item['details']['source_summary'].keys())
        result[batch] = dict(totals=totals,meta=columns,event=fields,details=nested,summary=summary)
    return dict(revision=REVISION,digest=DIGEST,batches=result)


if __name__=='__main__':
    data = inspect(Path(sys.argv[1]))
    print(json.dumps(data,sort_keys=True,indent=2))
    if '--verify' in sys.argv and json.loads(Path(__file__).with_suffix('.json').read_bytes())!=data:
        raise ValueError('different published counts')
