"""Audit only scheduling metadata in Microsoft's sanitized Philly release (CC BY 4.0).

https://github.com/msr-fiddle/philly-traces
Pass a local copy of trace-data.tar.gz. No downloads, extraction to disk or identifiers in output.
"""
import argparse
from collections import Counter
from datetime import date, datetime, timedelta
import hashlib
import json
from pathlib import Path
import tarfile


ARCHIVE = '2037ccf63a725a02be718b0e1aeee6142c90b7f62d0d849295120e9f6ba13d2c'
MEMBER = 'trace-data/cluster_job_log'
DEST = Path(__file__).with_suffix('.json')


def read_jobs(path):
    with path.open('rb') as raw:
        if hashlib.file_digest(raw, 'sha256').hexdigest() != ARCHIVE:
            raise ValueError('Microsoft Philly Git LFS digest mismatch')
    with tarfile.open(path, 'r|gz', bufsize=262144) as tf:
        for member in tf:
            if member.name == MEMBER and member.isfile():
                with tf.extractfile(member) as stream:
                    data = stream.read()
                return hashlib.sha256(data).hexdigest(), json.loads(data)
    raise ValueError('Missing job log')


def seconds(value):
    # The release notebook treats all three values as missing.
    if value in (None, '', 'None'):
        return None
    d = datetime.fromisoformat(value)
    if d.tzinfo is not None or d.microsecond:
        raise ValueError('Expected a local clock with whole seconds')
    return (d - datetime(1970, 1, 1)) // timedelta(seconds=1)


def counters(jobs):
    keys = Counter(j['jobid'] for j in jobs)
    c = Counter(jobs=len(jobs), unique_ids=len(keys), duplicate_ids=sum(v > 1 for v in keys.values()))
    status, last_missing = Counter(), Counter()
    spans = Counter()
    for j in jobs:
        status[j['status']] += 1
        submitted = seconds(j['submitted_time'])
        c['submit_missing'] += submitted is None
        rows = j['attempts']
        c['attempts'] += len(rows)
        if not rows:
            c['jobs_no_attempt'] += 1
            continue
        c['jobs_one_attempt' if len(rows) == 1 else 'jobs_many_attempts'] += 1
        spans['max_attempts'] = max(spans['max_attempts'], len(rows))
        pairs = [(seconds(a['start_time']), seconds(a['end_time'])) for a in rows]
        multiplicity = Counter(a for a, _ in pairs if a is not None)
        c['jobs_reused_start'] += max(multiplicity.values(), default=0) > 1
        c['jobs_last_end_missing'] += pairs[-1][1] is None
        c['jobs_last_has_end_no_start'] += pairs[-1][1] is not None and pairs[-1][0] is None
        if pairs[-1][1] is None:
            last_missing[j['status']] += 1
        # No worker pseudonyms or task keys leave this loop.
        placements = [frozenset(r['ip'] for r in a['detail'] if r['ip']) for a in rows]
        host_count = Counter(h for place in placements for h in place)
        group_count = Counter(placements)
        c['jobs_without_any_worker'] += not host_count
        c['jobs_reusing_worker'] += any(n > 1 for n in host_count.values())
        c['last_end_known'] += pairs[-1][1] is not None
        c['last_positive'] += all(t is not None for t in pairs[-1]) and pairs[-1][0] < pairs[-1][1]
        c['last_none_literal'] += rows[-1]['end_time'] == 'None'
        c['last_positive_with_worker'] += bool(placements[-1]) and all(
            t is not None for t in pairs[-1]) and pairs[-1][0] < pairs[-1][1]
        for i, a in enumerate(placements):
            if not a:
                c['unobserved_placement'] += 1
                continue
            if len(rows) == 1:
                continue
            c['retried_with_placement'] += 1
            c['retried_unique_whole_placement'] += group_count[a] == 1
            c['retried_any_unique_worker'] += any(host_count[h] == 1 for h in a)
            c['retried_each_worker_unique'] += all(host_count[h] == 1 for h in a)
            c['retried_with_start'] += pairs[i][0] is not None
            if i and placements[i-1]:
                c['adjacent_placements_known'] += 1
                c['adjacent_shared_worker'] += not a.isdisjoint(placements[i-1])
                c['adjacent_same_placement'] += a == placements[i-1]
        clean = submitted is not None and keys[j['jobid']] == 1
        monotonic = True
        wait = 0
        for i, (start, end) in enumerate(pairs):
            c['with_worker'] += bool(placements[i])
            c['missing_start'] += start is None
            c['missing_end'] += end is None
            c['missing_both'] += start is None and end is None
            c['missing_nonfinal_end'] += end is None and i < len(rows)-1
            if start is not None:
                c['before_submission'] += submitted is not None and start < submitted
                if submitted is not None and not i:
                    c['first_start_after_submit'] += start > submitted
                    c['first_start_equal_submit'] += start == submitted
                    c['first_start_before_submit'] += start < submitted
                c['resolved_by_id_and_start'] += keys[j['jobid']] == 1 and multiplicity[start] == 1
                c['reused_start_attempts'] += multiplicity[start] > 1
            complete = start is not None and end is not None
            c['complete'] += complete
            c['positive'] += complete and end > start
            c['zero'] += complete and end == start
            c['inverted'] += complete and end < start
            if complete and end < start:
                # A descriptive check of the four decreasing wall-clock intervals.
                c['inverted_both_on_2017_11_05'] += all(
                    (datetime(1970, 1, 1) + timedelta(seconds=v)).date() == date(2017, 11, 5)
                    for v in (start, end))
            clean &= complete and end > start and submitted is not None and start >= submitted
            if not i:
                continue
            c['neighbours'] += 1
            prev_start, prev_end = pairs[i-1]
            if prev_start is not None and start is not None:
                c['start_backwards'] += start < prev_start
            if prev_end is None or start is None:
                c['unmeasured_gap'] += 1
                monotonic = False
                continue
            gap = start - prev_end
            c['positive_gap'] += gap > 0
            c['touching'] += gap == 0
            c['overlap_order'] += gap < 0
            wait += gap
            monotonic &= gap >= 0
        if clean and monotonic:
            spans['complete_ordered_jobs'] += 1
            spans['final_end_without_successor'] += 1
            if len(rows) > 1:
                spans['complete_ordered_retries'] += 1
                spans['gapped_jobs'] += wait > 0
                spans['between_attempt_seconds'] += wait
                spans['adjacent_retries'] += len(rows)-1
                spans['gapped_retries'] += sum(y < a for (_, y), (a, _) in zip(pairs, pairs[1:]))
                for (_, end), (start, _) in zip(pairs, pairs[1:]):
                    if start - end > 0:
                        spans['gap_seconds_max'] = max(spans['gap_seconds_max'], start-end)
                        spans['gap_seconds_min'] = min(spans.get('gap_seconds_min', start-end), start-end)
            if all(placements):
                spans['complete_with_placement'] += 1
                if len(rows) > 1:
                    spans['repeats_with_placement'] += 1
                    spans['attempts_on_repeats'] += len(rows)
                    spans['same_placement_reused_jobs'] += any(v > 1 for v in group_count.values())
                    spans['unique_placement_attempts'] += sum(group_count[a] == 1 for a in placements)
    return dict(counts=c, positive_ordered=spans, status=status, missing_last_end_by_status=last_missing)


def audit(path):
    digest, jobs = read_jobs(path)
    result = counters(jobs)
    c = result['counts']
    if not (c['jobs'] == c['unique_ids']
            and c['jobs'] == 117325 == c['jobs_no_attempt'] + c['jobs_one_attempt'] + c['jobs_many_attempts']
            and c['attempts'] == c['jobs'] - c['jobs_no_attempt'] + c['neighbours']
            and c['with_worker'] + c['unobserved_placement'] == c['attempts']
            and c['jobs_last_end_missing'] == sum(result['missing_last_end_by_status'].values())
            and c['jobs_last_end_missing'] + c['last_end_known'] == c['jobs'] - c['jobs_no_attempt']
            and c['complete'] == c['positive'] + c['zero'] + c['inverted']
            and c['complete'] + c['missing_end'] + c['missing_start'] - c['missing_both'] == c['attempts']
            and c['missing_end'] == c['missing_nonfinal_end'] + c['jobs_last_end_missing']
            and c['neighbours'] == c['unmeasured_gap'] + c['positive_gap'] + c['touching'] + c['overlap_order']):
        raise ValueError('Aggregate mismatch')
    return dict(archive_sha256=ARCHIVE, member=MEMBER, member_sha256=digest, **result)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('archive', type=Path)
    parser.add_argument('--write', action='store_true', help='create aggregate file once')
    args = parser.parse_args()
    payload = (json.dumps(audit(args.archive), indent=2, sort_keys=True) + '\n').encode()
    if args.write:
        with DEST.open('xb') as f:
            f.write(payload)
    elif DEST.read_bytes().replace(b'\r\n', b'\n') != payload:
        raise ValueError('Stored audit differs')
    print(hashlib.sha256(payload).hexdigest())
