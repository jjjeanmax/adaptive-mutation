"""Run Codex 13dc0c2 group_check87.py (and blind_review.py) unchanged on every example; compare with score8.

The code of Codex runs only as a subprocess from a private copy of revision 13dc0c2 under python -I -B; nothing
of it is imported here. The copy holds exactly the 35 files of analyses/article_chain_20261221/manifest87.json
(commit 02772090), each taken with ``git show 13dc0c2:<path>`` into a temporary directory and checked against
the SHA-256 of the manifest (after CRLF -> LF). Outputs: strict/<case>/group_check87.json, blind_review.json,
run.txt; strict/compare.json.
Run: python -I strict/run_strict.py <repository with commits 13dc0c2 and 02772090>
"""
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
B = HERE.parent
REVISION, MANIFEST_COMMIT = '13dc0c2', '02772090'
MANIFEST = 'analyses/article_chain_20261221/manifest87.json'
COPY = LAB = GROUP = REVIEW = TIMING = None  # set by private_copy()


def git_show(repo, rev, path):
    r = subprocess.run(['git', '-C', str(repo), 'show', '%s:%s' % (rev, path)], capture_output=True)
    if r.returncode:
        raise SystemExit('git show %s:%s failed: %s' % (rev, path, r.stderr.decode('utf-8', 'replace')[:300]))
    return r.stdout


def private_copy(repo, root):
    """The 35 manifest files of 13dc0c2 in root, each checked against the manifest digest."""
    global COPY, LAB, GROUP, REVIEW, TIMING
    files = json.loads(git_show(repo, MANIFEST_COMMIT, MANIFEST))['files']
    for path, digest in sorted(files.items()):
        data = git_show(repo, REVISION, path)
        if hashlib.sha256(data.replace(b'\r\n', b'\n')).hexdigest() != digest:
            raise SystemExit('digest of %s differs from manifest87.json' % path)
        target = Path(root) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    COPY = Path(root)
    LAB = COPY / 'experiments' / 'article2-attack-state-lab-v02'
    GROUP = COPY / 'analyses' / 'article_chain_20261221' / 'group_check87.py'
    REVIEW = LAB / 'phase_replay' / 'blind_review.py'
    TIMING = LAB / 'phase_replay' / 'blind_timing.py'
    return len(files)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def canon(p):
    data = json.loads(Path(p).read_bytes())
    return hashlib.sha256((json.dumps(data, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n')
                          .encode('ascii')).hexdigest()


def used_schedule(d):
    cond = json.loads((d / 'conditions.json').read_bytes())
    proj = dict(version='phase-schedule/1', conditions=cond['conditions'],
                tasks=[{k: t[k] for k in ('session', 'task', 'condition')} for t in cond['tasks']])
    blob = (json.dumps(proj, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    for p in sorted((d / 'schedules').glob('schedule_*.json')):
        if canon(p) == hashlib.sha256(blob).hexdigest():
            return p.name, canon(p)
    raise SystemExit('no schedule for ' + d.name)


def call(args, log):
    out = subprocess.run([sys.executable, '-I', '-B', *map(str, args)], cwd=LAB, capture_output=True, text=True)
    tail = (out.stderr.strip().splitlines() or [''])[-1]
    log.append('$ python -I -B %s\nexit %d\nstdout: %s\nstderr (last line): %s\n' %
               (' '.join(Path(a).name if isinstance(a, Path) else str(a) for a in args), out.returncode,
                out.stdout.strip(), tail))
    return out.returncode


def compare(score, strict):
    """Differences between the score8 strict block and the real group_check87 report (expected: none)."""
    diffs = []
    for c, part in score['conditions'].items():
        theirs = strict['conditions'][c]
        for m, mine in part['models'].items():
            t = theirs['models'][m]
            for row in t['classes']:
                q = str(row['q'])
                own = mine['strict']['classes'].get(q)
                ref = None if row['status'] == 'absent' else dict(
                    n=row['n'], timely_lower=row['lower'], timely_upper=row['upper'], excluded=row['excluded'],
                    ambiguous=row['ambiguous'], status=row['status'])
                if own != ref:
                    diffs.append([c, m, q, own, ref])
            for k in ('changes', 'transition_lower', 'transition_upper'):
                if mine['strict'][k] != t[k]:
                    diffs.append([c, m, k, mine['strict'][k], t[k]])
            inc = bool(theirs['unverified_bindings'] or t['unknown_reference_ns'] or
                       any(r['status'] == 'incomplete' for r in t['classes']))
            if inc != mine['strict']['incomplete']:
                diffs.append([c, m, 'incomplete', mine['strict']['incomplete'], inc])
    # first hits per boundary: score8 lists labelled-labelled boundaries, Codex details.tasks[].first
    mine = {(e['session'], e['task'], e['t_change_ns'], m): v for e in score['transitions']
            for m, v in e['models'].items()}
    for task in strict['details']['tasks']:
        for m, rows in task['first'].items():
            for x in rows:
                k = (task['session'], task['task'], x['start_ns'], m)
                own = mine.pop(k, None)
                ref = [x['first_possible_ns'], x['first_guaranteed_ns'], x['status']]
                if own is None or [own['first_possible_ns'], own['first_guaranteed_ns'], own['status']] != ref:
                    diffs.append(['first', list(k), own, ref])
    for k in mine:
        diffs.append(['first only in score8', list(k)])
    return diffs


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    with tempfile.TemporaryDirectory() as tmp:
        print('private copy of %s: %d files' % (REVISION, private_copy(sys.argv[1], tmp)))
        run_all()


def run_all():
    summary = {}
    for d in sorted(p for p in (B / 'examples').iterdir() if (p / 'plan.json').exists()):
        out = HERE / d.name
        if out.exists():
            shutil.rmtree(out)
        out.mkdir()
        log = []
        name, pin = used_schedule(d)
        log.append('SCHEDULE_PIN from %s: %s\n' % (name, pin))
        files = [d / 'plan.json', d / 'answers.json', d / 'labels.jsonl', d / 'clock.json', d / 'conditions.json']
        args = [GROUP]
        for f in files:
            args += [f, sha(f)]
        code = call(args + [pin, out / 'group_check87.json'], log)
        call([REVIEW, d / 'plan.json', sha(d / 'plan.json'), d / 'answers.json', sha(d / 'answers.json'),
              d / 'labels.jsonl', sha(d / 'labels.jsonl'), out / 'blind_review.json'], log)
        if d.name.startswith('k4_'):
            # naive clock: every original receipt turned into a record, nothing excluded (what K4 forbids)
            rows = {(r['session'], r['task'], r['window']): r
                    for r in json.loads((d / 'answers.json').read_bytes())['rows']}
            recs = []
            for line in (d / 'receipts.jsonl').read_bytes().splitlines():
                r = json.loads(line)
                for m, fp in sorted(r['fingerprints'].items()):
                    recs.append(dict(session=r['session'], task=r['task'], window=r['window'], model=m,
                                     decision_sha256=fp, received_ns=r['after_ns'],
                                     error_ns=0 if r['before_ns'] is None else r['after_ns'] - r['before_ns'] + r['resolution_ns']))
            naive = dict(json.loads((d / 'clock.json').read_bytes()), records=recs)
            blob = (json.dumps(naive, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
            (out / 'clock_naive.json').write_bytes(blob)
            call([TIMING, d / 'plan.json', sha(d / 'plan.json'), d / 'answers.json', sha(d / 'answers.json'),
                  d / 'labels.jsonl', sha(d / 'labels.jsonl'), out / 'clock_naive.json',
                  hashlib.sha256(blob).hexdigest(), out / 'blind_timing_naive.json'], log)
        score = subprocess.run([sys.executable, '-I', str(B / 'score8.py'), 'score', str(d)], capture_output=True)
        mine = json.loads(score.stdout)
        if code == 0 and 'error' not in mine:
            strict = json.loads((out / 'group_check87.json').read_bytes())
            summary[d.name] = dict(strict_exit=code, score8='report', differences=compare(mine, strict),
                                   all_counts_met=strict['all_counts_met'])
        else:
            summary[d.name] = dict(strict_exit=code, score8=mine.get('error', 'report'))
        (out / 'run.txt').write_text(''.join(log), encoding='utf-8', newline='\n')
    (HERE / 'compare.json').write_text(json.dumps(summary, ensure_ascii=False, indent=1, sort_keys=True) + '\n',
                                       encoding='utf-8', newline='\n')
    print(json.dumps(summary, ensure_ascii=False, indent=1, sort_keys=True))


if __name__ == '__main__':
    main()
