"""Reconcile released session summaries and scoring keys, emitting no raw session or endpoint identifiers."""
from collections import defaultdict
from datetime import datetime
import gzip
from hashlib import sha256
import json
from pathlib import Path
import re
from urllib.request import urlopen


ROOT = 'https://archive.ll.mit.edu/ideval/'
FILES = {
    'session_1998': ('data/1998/testing/week1/monday/bsm.list.gz',
                     '7dbba58ba19ed2680856e407297af3668d7349c733a4b3e068e20a3c203d3d24'),
    'detection_1999': ('files/master-listfile-condensed.txt',
                       '1096218e9656c4d293d4f0fb2fb5487675658699240a08459ce1fb39c384e061'),
    'identification_1999': ('files/master_identifications.list',
                            'a846461887d3d9f9203137d631ac001648b9ecec97d21c4edc88ee19db5e9335'),
}
SEGMENT = re.compile(r'^\s*(\d{2}\.\d{6})\s*(\d{2}/\d{2}/\d{4})\s+(\d{2}:\d{2}:\d{2})\s+(\d{2}:\d{2}:\d{2})', re.M)


def seconds(time):
    hours, minutes, secs = map(int,time.split(':'))
    return 3600*hours + 60*minutes + secs


def epoch(date, time):
    return int((datetime.strptime(date+' '+time,'%m/%d/%Y %H:%M:%S')-datetime(1999,1,1)).total_seconds())


def audit():
    raw = {}
    for kind,(path,digest) in FILES.items():
        with urlopen(ROOT+path, timeout=20) as response:
            data = response.read(500_001)
        if len(data)>500_000 or sha256(data).hexdigest()!=digest:
            raise ValueError('published tabulation differs')
        raw[kind] = data
    old = [line.split() for line in gzip.decompress(raw['session_1998']).splitlines()]
    if not all(len(row)==11 and row[0].isdigit() for row in old):
        raise ValueError('unexpected historical session table')
    controls = []
    for block in re.split(r'(?:\r?\n){2,}',raw['identification_1999'].decode('latin1')):
        if block.strip():
            fields = dict((k,v.strip()) for k,v in re.findall(r'(?m)^([a-zA-Z_]+):\s*([^\r\n]*)',block))
            controls.append((fields['ID'],epoch(fields['Date'],fields['Start_Time']),seconds(fields['Duration'])))
    rows = defaultdict(list)
    for key,date,at,duration in SEGMENT.findall(raw['detection_1999'].decode('latin1')):
        rows[key].append((epoch(date,at),seconds(duration)))
    if len(set(key for key,_,_ in controls))!=len(controls) or set(rows)!={key for key,_,_ in controls}:
        raise ValueError('episode keys differ')
    exact_start, exact_end, contained = 0,0,0
    examples = []
    for key,start,duration in controls:
        times = sorted(set(rows[key]))
        first = times[0][0]
        last = max(x+t for x,t in times)
        exact_start += first == start
        exact_end += last == start+duration
        contained += all(start<=x and x+t<=start+duration for x,t in times)
        if (2<=len(times)<=5 and first == start and last == start+duration and all(t>0 for _,t in times)
                and all(left+span<=right for (left,span),(right,_) in zip(times,times[1:]))):
            examples.append(dict(incident_scoring_duration_s=duration,
                                 distinct_observed_time_intervals_s=[[x-start,x-start+t] for x,t in times],
                                 detection_rows_for_instance=len(rows[key])))
    if not examples:
        raise ValueError('no eligible grouped example')
    return dict(schema='Lab02-MIT-1998-session-and-1999-episode-link/1',
                sources={k:dict(url=ROOT+p,sha256=h) for k,(p,h) in FILES.items()},
                scoring_semantics=ROOT+'docs/id99-eval-ll.html',
                session_1998=dict(file='first Monday, week one test BSM session index',rows=len(old),
                                  distinct_numeric_row_ids=len({r[0] for r in old}),
                                  rows_with_dash_in_name_field=sum(r[-1]==b'-' for r in old),
                                  benign_labels_inferred_from_unannotated_test_file=0),
                episode_1999=dict(detection_rows=sum(map(len,rows.values())),identification_instances=len(controls),
                                  identical_instance_keys_in_both_lists=len(rows),
                                  instances_with_multiple_detection_rows=sum(len(v)>1 for v in rows.values()),
                                  instances_with_same_first_start=exact_start,instances_with_same_last_end=exact_end,
                                  instances_containing_every_reported_segment=contained,
                                  instances_passing_diagnostic_example_filter=len(examples),example=examples[0]),
                selection='First identification-file entry with 2 to 5 nonoverlapping distinct positive-length intervals and matching outer bounds; illustrative post hoc, not prevalence or validation.',
                scope='1998 has file-local session identifiers. 1999 has scoring-instance identifiers across two tables, both produced by the same evaluator. Multiple session intervals share a single instance key. These are different releases and no cross-year identity join was performed.',
                independently_observed_child_task_id=None,ground_truth_within_session_phase=None,guard_decisions_scored=0)


if __name__ == '__main__':
    result = audit()
    path = Path(__file__).with_suffix('.json')
    if path.exists():
        if json.loads(path.read_bytes()) != result:
            raise ValueError('published aggregate differs')
    else:
        with path.open('x',encoding='utf-8',newline='\n') as out:
            json.dump(result,out,indent=2,sort_keys=True)
            out.write('\n')
